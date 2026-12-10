package magic

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Tests for the ELF work budget (elfReadMax and friends): inputs built
// to make the analysis do as much work as the format allows must stay
// within the budget in time, reads and allocation, and must not turn into
// an error.

// elfTimeMax is the wall time allowed for one tryELF call in these
// tests: generous for a loaded machine, but far below what the
// unbounded loops took (minutes to hours). See bestTime.
const elfTimeMax = 2 * time.Second

type elfStats struct {
	calls int   // readAt calls
	bytes int64 // bytes requested from readAt
	alloc uint64
	dur   time.Duration
}

// elfMeasure runs tryELF on a regular file of the given size served by
// ra, the way File does (the first 7 MiB in memory), and reports what it
// cost.
func elfMeasure(ra io.ReaderAt, size int64, flags Flags) (string, int, error, elfStats) {
	fbuf := make([]byte, min(size, 7<<20))
	k, _ := ra.ReadAt(fbuf, 0)
	return elfMeasureBuf(fbuf[:k], ra, size, flags)
}

// elfMeasureBuf is elfMeasure with the in-memory part given.
func elfMeasureBuf(fbuf []byte, ra io.ReaderAt, size int64, flags Flags) (string, int, error, elfStats) {
	st := new(elfStats)
	b := &buffer{
		fbuf:    fbuf,
		hasFile: true,
		regular: true,
		size:    size,
		mode:    0755,
		readAt: func(p []byte, off int64) (int, error) {
			st.calls++
			st.bytes += int64(len(p))
			return ra.ReadAt(p, off)
		},
	}
	ms := &matchState{flags: flags, mode: b.mode}
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	t0 := time.Now()
	r := ms.tryELF(b)
	st.dur = time.Since(t0)
	// The reads, bytes and allocation above are those of this run. Only
	// the time is taken again if it is over the bound.
	st.dur = bestTime(st.dur, elfTimeMax, func() time.Duration {
		again := *b
		again.readAt = ra.ReadAt
		t0 := time.Now()
		(&matchState{flags: flags, mode: b.mode}).tryELF(&again)
		return time.Since(t0)
	})
	runtime.ReadMemStats(&m1)
	st.alloc = m1.TotalAlloc - m0.TotalAlloc
	return string(ms.out), r, ms.err, *st
}

func checkELFBudget(t testing.TB, name string, st elfStats, checkTime bool) {
	t.Helper()
	if st.calls > elfReadCallsMax {
		t.Errorf("%s: %d read calls, budget %d", name, st.calls, elfReadCallsMax)
	}
	if st.bytes > elfReadMax {
		t.Errorf("%s: %d bytes read, budget %d", name, st.bytes, elfReadMax)
	}
	if st.alloc > elfAllocMax {
		t.Errorf("%s: %d bytes allocated, budget %d", name, st.alloc, elfAllocMax)
	}
	if checkTime && st.dur > elfTimeMax {
		t.Errorf("%s: took %v", name, st.dur)
	}
}

// elfSparse writes a sparse file of the given size with the given pieces
// of data at the given offsets.
func elfSparse(t *testing.T, size int64, parts map[int64][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "elf")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	for off, b := range parts {
		if _, err := f.WriteAt(b, off); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// elfHeader64 returns a little-endian ELF64 header.
func elfHeader64(typ, machine uint16, phoff, shoff uint64, phnum, shnum, shstrndx uint16) []byte {
	h := make([]byte, 64)
	copy(h, "\x7fELF\x02\x01\x01")
	le.PutUint16(h[16:], typ)
	le.PutUint16(h[18:], machine)
	le.PutUint32(h[20:], 1)
	le.PutUint64(h[32:], phoff)
	le.PutUint64(h[40:], shoff)
	le.PutUint16(h[52:], 64)
	le.PutUint16(h[54:], 56)
	le.PutUint16(h[56:], phnum)
	le.PutUint16(h[58:], 64)
	le.PutUint16(h[60:], shnum)
	le.PutUint16(h[62:], shstrndx)
	return h
}

// elfShdrs64 returns n identical ELF64 section headers.
func elfShdrs64(n int, typ uint32, off, size uint64) []byte {
	b := make([]byte, 64*n)
	for i := 0; i < n; i++ {
		s := b[64*i:]
		le.PutUint32(s[4:], typ)
		le.PutUint64(s[24:], off)
		le.PutUint64(s[32:], size)
	}
	return b
}

func runELFFile(t *testing.T, path string, flags Flags) (string, elfStats) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	out, r, eerr, s := elfMeasure(f, st.Size(), flags)
	if eerr != nil || r == -1 {
		t.Errorf("tryELF returned %d, error %v (output %q)", r, eerr, out)
	}
	return out, s
}

// TestELFBudgetSunwCap is audit finding C1 at the format's limits: 32768
// SHT_SUNW_cap section headers that all cover the same 32 MiB of zeros
// (tag CA_SUNW_NULL, which upstream reads one entry at a time for the
// whole section, for every section: about 2^36 reads).
func TestELFBudgetSunwCap(t *testing.T) {
	const capSize = 32 << 20
	cases := []struct {
		name         string
		shoff, size  int64
		capOff       uint64
		capSize      uint64
		wantContains string
	}{
		// Headers and capability data beyond the in-memory buffer:
		// every read is a system call.
		{"file", 36 << 20, 36<<20 + 64*elfShnumMax, 4096, capSize, ", can't read elf section at "},
		// All within the first 7 MiB: no system calls, all CPU.
		{"buffer", 64, 7 << 20, 3 << 20, 4 << 20, ", can't read elf section at "},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := elfSparse(t, c.size, map[int64][]byte{
				0:       elfHeader64(etRel, emAMD64, 0, uint64(c.shoff), 0, elfShnumMax, 0),
				c.shoff: elfShdrs64(elfShnumMax, shtSunwCap, c.capOff, c.capSize),
			})
			out, st := runELFFile(t, path, 0)
			checkELFBudget(t, c.name, st, true)
			if !strings.Contains(out, c.wantContains) {
				t.Errorf("output %q does not contain %q", out, c.wantContains)
			}
			t.Logf("%s: %v, %d calls, %d bytes, %d allocated: %q", c.name, st.dur, st.calls, st.bytes, st.alloc, out)
		})
	}
}

// TestELFBudgetNoteSections is audit finding C6 at the format's limits:
// SHT_NOTE section headers of 127 MiB each (just under elfShsizeMax) on a
// sparse file. Upstream allocates and reads each one whole, 256 of them
// before the note limit stops it.
func TestELFBudgetNoteSections(t *testing.T) {
	const noteSize = 127 << 20
	shoff := int64(noteSize + 8192)
	// Notes that each take one note slot and continue: name "X",
	// type 1, no description.
	smallNotes := bytes.Repeat(elfNote(le, "X", 1, nil), 4096/16)
	cases := []struct {
		name  string
		shnum int
		data  []byte // note data at offset 4096 (zeros if nil)
		want  string
	}{
		{"256-zero", 256, nil, ", stripped, too many notes (256)"},
		{"32768-zero", elfShnumMax, nil, ", stripped, too many notes (256)"},
		{"256-notes", 256, smallNotes, ", stripped, too many notes (256)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			parts := map[int64][]byte{
				0:     elfHeader64(etRel, emAMD64, 0, uint64(shoff), 0, uint16(c.shnum), 0),
				shoff: elfShdrs64(c.shnum, shtNote, 4096, noteSize),
			}
			if c.data != nil {
				parts[4096] = c.data
			}
			path := elfSparse(t, shoff+64*int64(c.shnum), parts)
			out, st := runELFFile(t, path, 0)
			checkELFBudget(t, c.name, st, true)
			if out != c.want {
				t.Errorf("got %q, want %q", out, c.want)
			}
			t.Logf("%s: %v, %d calls, %d bytes, %d allocated: %q", c.name, st.dur, st.calls, st.bytes, st.alloc, out)
		})
	}
}

// elfPhdrs64 returns n identical ELF64 program headers.
func elfPhdrs64(n int, typ uint32, off, vaddr, filesz uint64) []byte {
	b := make([]byte, 56*n)
	for i := 0; i < n; i++ {
		p := b[56*i:]
		le.PutUint32(p[0:], typ)
		le.PutUint64(p[8:], off)
		le.PutUint64(p[16:], vaddr)
		le.PutUint64(p[32:], filesz)
		le.PutUint64(p[48:], 4)
	}
	return b
}

// TestELFBudgetMaxCalls covers the inputs that make the most reads, with
// all headers beyond the in-memory buffer so that each read is a system
// call.
func TestELFBudgetMaxCalls(t *testing.T) {
	const hdrOff = 8 << 20
	// A core file with elfPhnumMax program headers and an auxv note of
	// 50 AT_EXECFN entries whose address is in no segment: each lookup
	// reads every program header (about 100000 reads).
	var auxv []byte
	for i := 0; i < 50; i++ {
		auxv = le.AppendUint64(auxv, atLinuxExecfn)
		auxv = le.AppendUint64(auxv, 0x1234)
	}
	notes := elfNote(le, "CORE", ntAuxv, auxv)
	phdrs := elfPhdrs64(elfPhnumMax, 0, 0, 0, 0)
	copy(phdrs, elfPhdrs64(1, ptNote, 4096, 0, uint64(len(notes))))
	corePath := elfSparse(t, hdrOff+int64(len(phdrs)), map[int64][]byte{
		0:      elfHeader64(etCore, emAMD64, hdrOff, 0, elfPhnumMax, 0, 0),
		4096:   notes,
		hdrOff: phdrs,
	})
	out, st := runELFFile(t, corePath, 0)
	checkELFBudget(t, "core-auxv", st, true)
	if out != ", SVR4-style" {
		t.Errorf("core-auxv: got %q", out)
	}
	t.Logf("core-auxv: %v, %d calls, %d bytes, %d allocated: %q", st.dur, st.calls, st.bytes, st.alloc, out)

	// An executable with elfPhnumMax PT_DYNAMIC segments of
	// elfNBufSize bytes and elfShnumMax empty note sections: the most
	// a file within upstream's count limits reads (just under the byte
	// budget), so the output is complete.
	shoff := int64(hdrOff + 56*elfPhnumMax)
	execPath := elfSparse(t, shoff+64*elfShnumMax, map[int64][]byte{
		0:      elfHeader64(etExec, emAMD64, hdrOff, uint64(shoff), elfPhnumMax, elfShnumMax, 0),
		hdrOff: elfPhdrs64(elfPhnumMax, ptDynamic, 4096, 0, elfNBufSize),
		shoff:  elfShdrs64(elfShnumMax, shtNote, 4096, 0),
	})
	out, st = runELFFile(t, execPath, 0)
	checkELFBudget(t, "exec-max", st, true)
	if out != ", dynamically linked, stripped" {
		t.Errorf("exec-max: got %q", out)
	}
	t.Logf("exec-max: %v, %d calls, %d bytes, %d allocated: %q", st.dur, st.calls, st.bytes, st.alloc, out)
}

// fileCost runs m.File(path) twice (the first time to warm up) and
// reports the result, time and allocation of the second run.
func fileCost(m *Magic, path string) (string, error, time.Duration, uint64) {
	m.File(path)
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	t0 := time.Now()
	got, err := m.File(path)
	dur := time.Since(t0)
	runtime.ReadMemStats(&m1)
	dur = bestTime(dur, elfTimeMax, func() time.Duration {
		t0 := time.Now()
		m.File(path)
		return time.Since(t0)
	})
	return got, err, dur, m1.TotalAlloc - m0.TotalAlloc
}

// TestELFBudgetFile runs the largest inputs above through File, which
// must describe them without an error, within the time limit and
// allocating at most elfAllocMax more than File with NoCheckELF (File
// itself allocates its 7 MiB read buffer, and as much again for the
// file's tail when the file is larger).
func TestELFBudgetFile(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	mNoELF, err := New(WithFlags(NoCheckELF))
	if err != nil {
		t.Fatal(err)
	}
	capPath := elfSparse(t, 36<<20+64*elfShnumMax, map[int64][]byte{
		0:        elfHeader64(etExec, emAMD64, 0, 36<<20, 0, elfShnumMax, 0),
		36 << 20: elfShdrs64(elfShnumMax, shtSunwCap, 4096, 32<<20),
	})
	shoff := int64(127<<20 + 8192)
	notePath := elfSparse(t, shoff+64*256, map[int64][]byte{
		0:     elfHeader64(etExec, emAMD64, 0, uint64(shoff), 0, 256, 0),
		shoff: elfShdrs64(256, shtNote, 4096, 127<<20),
	})
	for _, c := range []struct{ path, want string }{
		{capPath, "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), no program header, can't read elf section at "},
		{notePath, "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), no program header, stripped, too many notes (256)"},
	} {
		got, err, dur, alloc := fileCost(m, c.path)
		_, _, _, base := fileCost(mNoELF, c.path)
		if err != nil {
			t.Errorf("%s: error %v", c.path, err)
		}
		if !strings.HasPrefix(got, c.want) {
			t.Errorf("got %q, want prefix %q", got, c.want)
		}
		if dur > elfTimeMax {
			t.Errorf("%s: took %v", c.path, dur)
		}
		if alloc > base+elfAllocMax || base > 20<<20 {
			t.Errorf("%s: %d bytes allocated, %d without ELF analysis", c.path, alloc, base)
		}
		t.Logf("%v, %d bytes allocated (%d without ELF analysis): %q", dur, alloc, base, got)
	}
}

// TestELFNoteWindow checks that notes read through the window (sections
// over elfNoteWindow bytes, notes crossing the window's edge, a name too
// long for the window) give the same result as reading the section
// whole. The expectations were verified against file(1) 5.48.
func TestELFNoteWindow(t *testing.T) {
	filler := elfNote(le, "Xy", 77, make([]byte, 20)) // 36 bytes
	buildID := elfNote(le, "GNU", ntGNUBuildID, []byte{
		0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	nbsdPi := make([]byte, 160)
	le.PutUint32(nbsdPi[80:], 77)
	copy(nbsdPi[124:], "crashy")
	cases := map[string]struct {
		secs []elfTestSec
		want string
	}{
		// The build ID note starts 4 bytes before the window's edge.
		"crossing-edge": {[]elfTestSec{{".note", shtNote, cat(
			bytes.Repeat(filler, 113), make([]byte, 0), buildID, elfNote(le, "GNU", ntGNUVersion, u32s(le, 0, 4, 4, 0)))}},
			", BuildID[sha1]=deadbeef000102030405060708090a0b0c0d0e0f, for GNU/Linux 4.4.0, stripped"},
		// 255 notes, then the build ID as the 256th, then more.
		"note-256": {[]elfTestSec{{".note", shtNote, cat(
			bytes.Repeat(filler, 255), buildID, bytes.Repeat(filler, 10))}},
			", BuildID[sha1]=deadbeef000102030405060708090a0b0c0d0e0f, stripped, too many notes (256)"},
		// The 257th note is not looked at.
		"note-257": {[]elfTestSec{{".note", shtNote, cat(
			bytes.Repeat(filler, 256), buildID)}},
			", stripped, too many notes (256)"},
		// Notes spread over several sections, each bigger than the
		// window.
		"multi-section": {[]elfTestSec{
			{".note.a", shtNote, bytes.Repeat(filler, 200)},
			{".note.b", shtNote, cat(bytes.Repeat(filler, 50), buildID)},
			{".note.c", shtNote, bytes.Repeat(filler, 200)}},
			", BuildID[sha1]=deadbeef000102030405060708090a0b0c0d0e0f, stripped, too many notes (256)"},
		// A NetBSD-CORE name of 8000 bytes: name and description do
		// not fit in the window together.
		"long-name": {[]elfTestSec{{".note", shtNote, elfNote(le,
			"NetBSD-CORE"+strings.Repeat("x", 8000), ntNetBSDCoreProcinfo, nbsdPi)}},
			", NetBSD-style, from 'crashy', pid=77, uid=0, gid=0, nlwps=0, lwp=0 (signal 0/code 0), stripped"},
		// A description that runs past the end of the section.
		"truncated": {[]elfTestSec{{".note", shtNote, cat(
			bytes.Repeat(filler, 150), buildID[:30])}},
			", stripped"},
	}
	for name, c := range cases {
		eb := &elfBuilder{class: elfClass64, typ: etRel, machine: emAMD64, secs: c.secs}
		data := eb.build()
		got, _, err := elfOutput(data, 0)
		if err != nil {
			t.Errorf("%s: error %v", name, err)
		}
		if got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.want)
		}
		if os.Getenv("ELF_WRITE_FIXTURES") != "" {
			os.WriteFile(filepath.Join(os.Getenv("ELF_WRITE_FIXTURES"), "notewin-"+name), data, 0o644)
		}
	}
}

// TestELFInterpTooLong pins a behaviour inherited from libmagic (audit
// C34): a PT_INTERP string over about 1000 bytes makes the ELF part of
// the description exceed the 1024-byte limit of a single print, and the
// whole identification fails with "output buffer space exceeded". This
// is what libmagic 5.48 does; changing it is a separate decision.
func TestELFInterpTooLong(t *testing.T) {
	interp := append([]byte("/lib/"+strings.Repeat("a", 1100)), 0)
	eb := &elfBuilder{class: elfClass64, typ: etExec, machine: emAMD64,
		phdrs: []elfTestPhdr{{typ: ptInterp, data: interp}},
		secs:  []elfTestSec{{".text", 1, []byte{0xc3}}}}
	data := eb.build()
	_, r, err := elfOutput(data, 0)
	if r != -1 || err == nil || err.Error() != "output buffer space exceeded" {
		t.Errorf("tryELF: got %d, %v", r, err)
	}
	path := filepath.Join(t.TempDir(), "interp")
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.File(path)
	if got != "" || err == nil || err.Error() != "output buffer space exceeded" {
		t.Errorf("File: got %q, %v", got, err)
	}
	// One byte shorter than the limit still works.
	interp = append([]byte("/lib/"+strings.Repeat("a", 1024-len(", interpreter /lib/"))), 0)
	eb.phdrs[0].data = interp
	if out, _, err := elfOutput(eb.build(), 0); err != nil || !strings.Contains(out, "interpreter /lib/aaa") {
		t.Errorf("shorter interpreter: got %q, %v", out, err)
	}
}

// elfMutate applies a few random edits to data, biased towards the
// header fields that drive the analysis.
func elfMutate(rng *rand.Rand, data []byte) []byte {
	d := append([]byte(nil), data...)
	vals := []uint64{0, 1, 4, 0x7f, 0xff, 0x7fff, 0x8000, 0xffff, 1 << 20, 127 << 20,
		128<<20 + 1, 0x7fffffff, 0x80000000, 0xffffffff, 1 << 40, 0x7fffffffffffffff,
		0x8000000000000000, 0xffffffffffffffff, shtNote, shtSunwCap, ptNote, ptDynamic,
		ptInterp, uint64(len(d)), uint64(len(d) - 64)}
	for n := 1 + rng.Intn(4); n > 0 && len(d) > 8; n-- {
		var off int
		if rng.Intn(3) == 0 && len(d) > 64 {
			off = 16 + rng.Intn(48) // ELF header fields
		} else {
			off = rng.Intn(len(d))
		}
		w := []int{1, 2, 4, 8}[rng.Intn(4)]
		if off+w > len(d) {
			continue
		}
		var v uint64
		if rng.Intn(2) == 0 {
			v = vals[rng.Intn(len(vals))]
		} else {
			v = rng.Uint64()
		}
		switch w {
		case 1:
			d[off] = byte(v)
		case 2:
			le.PutUint16(d[off:], uint16(v))
		case 4:
			le.PutUint32(d[off:], uint32(v))
		case 8:
			le.PutUint64(d[off:], v)
		}
	}
	if rng.Intn(10) == 0 {
		d = d[:rng.Intn(len(d)+1)]
	}
	return d
}

// elfMutationSeeds returns the fixtures the mutation tests start from.
func elfMutationSeeds() [][]byte {
	var seeds [][]byte
	for _, eb := range elfTestCases() {
		seeds = append(seeds, eb.build())
	}
	// Many note and capability sections over a shared region.
	seeds = append(seeds, cat(elfHeader64(etExec, emAMD64, 0, 4096, 0, 64, 0),
		make([]byte, 4096-64), elfShdrs64(32, shtNote, 64, 4000), elfShdrs64(32, shtSunwCap, 64, 4000)))
	return seeds
}

// TestELFMutationBudget runs a few thousand deterministic mutations of
// the fixtures, some padded with zeros to 9 MiB so that declared sizes and
// offsets can point at a large file beyond the in-memory buffer, and
// checks that none panics or exceeds the budget.
func TestELFMutationBudget(t *testing.T) {
	n := 4000
	if testing.Short() {
		n = 500
	}
	rng := rand.New(rand.NewSource(1))
	seeds := elfMutationSeeds()
	big := make([]byte, 9<<20)
	var worst elfStats
	for i := 0; i < n; i++ {
		d := elfMutate(rng, seeds[rng.Intn(len(seeds))])
		data := d
		if i%2 == 1 {
			copy(big, d)
			data = big
		}
		// Odd runs keep only 64 KiB in memory (as File with a small
		// WithBytesMax would), so that most reads go to readAt.
		fbuf := data[:min(len(data), 64<<10)]
		for _, fl := range []Flags{0, MimeType} {
			// fbuf aliases data: tryELF only reads it.
			out, _, _, st := elfMeasureBuf(fbuf, bytes.NewReader(data), int64(len(data)), fl)
			checkELFBudget(t, "mutation", st, true)
			if len(out) > 64<<10 {
				t.Errorf("mutation %d: output of %d bytes", i, len(out))
			}
			worst.calls = max(worst.calls, st.calls)
			worst.bytes = max(worst.bytes, st.bytes)
			worst.alloc = max(worst.alloc, st.alloc)
			worst.dur = max(worst.dur, st.dur)
		}
		if i%2 == 1 {
			clear(big[:len(d)])
		}
		if t.Failed() {
			t.Fatalf("mutation %d (seed 1) failed", i)
		}
	}
	t.Logf("worst of %d mutations: %d calls, %d bytes, %d allocated, %v", n, worst.calls, worst.bytes, worst.alloc, worst.dur)
}

// TestELFBudgetConstants checks the numbers the budget comment relies on.
func TestELFBudgetConstants(t *testing.T) {
	// The largest walk upstream's count limits allow for section
	// headers (2 reads of 49+64 bytes each, plus the string table's
	// header) must fit with room to spare.
	// header), plus a program header pass over elfPhnumMax headers
	// and a few segment and note section reads, must fit.
	calls := 2*elfShnumMax + 1 + 2*elfPhnumMax + 3*elfNotesMax
	bytes := elfShnumMax*(49+64) + 64 + elfPhnumMax*56 + 16*elfNBufSize + 16*elfNoteWindow
	if calls > elfReadCallsMax || bytes > elfReadMax {
		t.Errorf("budget too small for %d sections: %d calls, %d bytes", elfShnumMax, calls, bytes)
	}
	var e elfFile
	if s := binary.Size(e.scratch) + binary.Size(e.nbuf) + binary.Size(e.interp); s > elfAllocMax/8 {
		t.Errorf("elfFile buffers too large: %d", s)
	}
}
