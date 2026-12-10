// Allocation bound tests for the Go port of cdf.c and readcdf.c.
//
// Copyright (c) 2008 Christos Zoulas. All rights reserved.
// Distributed under the BSD license reproduced in magic/COPYING.

package magic

import (
	"encoding/binary"
	"math/rand"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// rawCDF assembles a CDF from explicit sectors. The header gets the given
// sector sizes and sensible defaults (one SAT sector at secid 0, no master
// SAT sectors, a minimum standard stream size of 4096); fix adjusts any
// header field afterwards. Every sector is padded to the sector size, and
// sector 0 starts at offset 1<<secP2 like in real files. secP2 must be at
// least 9.
func rawCDF(secP2, shortP2 uint16, fix func(h []byte), sectors ...[]byte) []byte {
	ss := 1 << secP2
	h := make([]byte, max(512, ss))
	binary.LittleEndian.PutUint64(h[0:], cdfMagic)
	binary.LittleEndian.PutUint16(h[24:], 0x3e)
	binary.LittleEndian.PutUint16(h[26:], 3)
	binary.LittleEndian.PutUint16(h[28:], 0xfffe)
	binary.LittleEndian.PutUint16(h[30:], secP2)
	binary.LittleEndian.PutUint16(h[32:], shortP2)
	binary.LittleEndian.PutUint32(h[44:], 1)
	binary.LittleEndian.PutUint32(h[56:], tMinStd)
	binary.LittleEndian.PutUint32(h[60:], uint32(0xfffffffe))
	binary.LittleEndian.PutUint32(h[68:], uint32(0xfffffffe))
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(h[76+i*4:], 0xffffffff)
	}
	binary.LittleEndian.PutUint32(h[76:], 0)
	if fix != nil {
		fix(h)
	}
	out := h
	for _, s := range sectors {
		out = append(out, cdfPad(s, ss)...)
	}
	return out
}

func cdfPad(b []byte, n int) []byte {
	if len(b) >= n {
		return b[:n]
	}
	return append(append([]byte(nil), b...), make([]byte, n-len(b))...)
}

// secids encodes a table of 32 bit sector ids, padded with FREE to n bytes.
func secids(n int, ids ...int32) []byte {
	b := make([]byte, n)
	for i := 0; i+4 <= n; i += 4 {
		v := int32(cdfSecidFree)
		if i/4 < len(ids) {
			v = ids[i/4]
		}
		binary.LittleEndian.PutUint32(b[i:], uint32(v))
	}
	return b
}

// chain returns the ids of a table in which entries first..first+n-1 form
// one chain; other entries are FREE.
func chain(first, n int) []int32 {
	ids := make([]int32, first+n)
	for i := range ids {
		ids[i] = cdfSecidFree
	}
	for i := first; i < first+n; i++ {
		ids[i] = int32(i + 1)
	}
	ids[first+n-1] = cdfSecidEndOfChain
	return ids
}

// dirEntry encodes one 128 byte directory entry.
func dirEntry(name string, typ uint8, first int32, size uint32) []byte {
	b := make([]byte, cdfDirectorySize)
	for k, c := range name {
		binary.LittleEndian.PutUint16(b[k*2:], uint16(c))
	}
	binary.LittleEndian.PutUint16(b[64:], uint16(2*(len(name)+1)))
	b[66] = typ
	b[67] = 1
	binary.LittleEndian.PutUint32(b[68:], 0xffffffff)
	binary.LittleEndian.PutUint32(b[72:], 0xffffffff)
	binary.LittleEndian.PutUint32(b[76:], 0xffffffff)
	binary.LittleEndian.PutUint32(b[116:], uint32(first))
	binary.LittleEndian.PutUint32(b[120:], size)
	return b
}

func concat(bs ...[]byte) []byte {
	var out []byte
	for _, b := range bs {
		out = append(out, b...)
	}
	return out
}

// cdfC2Input is the C2 scenario of the 2026-12-10 audit: 2,560 bytes with a
// short sector size of 2^20, a 64 entry short SAT chain and three user
// streams that all start on that chain. Each stream lookup used to allocate
// 64 sectors of 1 MiB before reading anything.
func cdfC2Input() []byte {
	return rawCDF(9, 20, func(h []byte) {
		binary.LittleEndian.PutUint32(h[48:], 2) // directory
		binary.LittleEndian.PutUint32(h[60:], 1) // short SAT
		binary.LittleEndian.PutUint32(h[64:], 1)
	},
		secids(512, -3, cdfSecidEndOfChain, cdfSecidEndOfChain, cdfSecidEndOfChain),
		secids(512, chain(0, 64)...),
		concat(
			dirEntry("Root Entry", cdfDirTypeRootStorage, 3, 512),
			dirEntry("FileHeader", cdfDirTypeUserStream, 0, 100),
			dirEntry(summaryName, cdfDirTypeUserStream, 0, 100),
			dirEntry(docSummaryName, cdfDirTypeUserStream, 0, 100),
		),
		make([]byte, 512),
	)
}

// cdfC10Input is the C10 scenario: a header claiming 257 master SAT sectors
// plus one byte. The SAT used to be allocated (16 MB) from that count.
func cdfC10Input() []byte {
	h := rawCDF(9, 6, func(h []byte) {
		binary.LittleEndian.PutUint32(h[68:], 0)   // first master SAT sector
		binary.LittleEndian.PutUint32(h[72:], 257) // master SAT sectors
		binary.LittleEndian.PutUint32(h[76:], 0xffffffff)
	})
	return append(h, 0)
}

// cdfBigSectorInput is the C28 scenario: 1 MiB sectors and a
// SummaryInformation stream of about 1.1 KB held in 64 byte short sectors
// (more than 16 of them).
func cdfBigSectorInput() []byte {
	ps := buildPropertySet(2, 0x0106, []cdfTestProp{
		propString(2, "Big sectors"),
		propString(6, strings.Repeat("x", 1000)),
	})
	n := (len(ps) + 63) / 64
	const ss = 1 << 20
	return rawCDF(20, 6, func(h []byte) {
		binary.LittleEndian.PutUint32(h[48:], 1) // directory
		binary.LittleEndian.PutUint32(h[60:], 3) // short SAT
		binary.LittleEndian.PutUint32(h[64:], 1)
	},
		secids(64, -3, cdfSecidEndOfChain, cdfSecidEndOfChain, cdfSecidEndOfChain),
		concat(
			dirEntry("Root Entry", cdfDirTypeRootStorage, 2, uint32(n*64)),
			dirEntry(summaryName, cdfDirTypeUserStream, 0, uint32(len(ps))),
		),
		ps,
		secids(ss, chain(0, n)...),
	)
}

// cdfFiletimeInput has a SummaryInformation whose last saved time is the
// given FILETIME.
func cdfFiletimeInput(t testing.TB, ft uint64) []byte {
	return buildCDF(t, []cdfTestEntry{
		{summaryName, cdfDirTypeUserStream, buildPropertySet(2, 0x0106, []cdfTestProp{
			propString(2, "Far future"),
			propFiletime(0x0d, ft),
		})},
	}, cdfTestOpts{})
}

// sharedPropertySet builds a property set with n index entries that all
// point at the same value (type typ, encoded val), with property ids
// first, first+step, ... and a property count of count (n when 0).
func sharedPropertySet(n int, first, step, typ uint32, val []byte, count uint32) []byte {
	hdr := make([]byte, 48)
	binary.LittleEndian.PutUint16(hdr[0:], 0xfffe)
	binary.LittleEndian.PutUint16(hdr[4:], 0x0106)
	binary.LittleEndian.PutUint16(hdr[6:], 2)
	binary.LittleEndian.PutUint32(hdr[24:], 1)
	binary.LittleEndian.PutUint32(hdr[0x1c+16:], 48)
	idx := make([]byte, 8+8*n)
	for i := 0; i < n; i++ {
		binary.LittleEndian.PutUint32(idx[8+i*8:], first+step*uint32(i))
		binary.LittleEndian.PutUint32(idx[12+i*8:], uint32(len(idx)))
	}
	v := binary.LittleEndian.AppendUint32(nil, typ)
	v = append(v, val...)
	if count == 0 {
		count = uint32(n)
	}
	binary.LittleEndian.PutUint32(idx[0:], uint32(len(idx)+len(v)))
	binary.LittleEndian.PutUint32(idx[4:], count)
	return concat(hdr, idx, v)
}

// cdfVectorInput has a SummaryInformation with one string vector of 100,000
// zero length elements. Upstream does not advance past a zero length, so
// each element costs no input; the property count is count.
func cdfVectorInput(t testing.TB, count uint32) []byte {
	val := binary.LittleEndian.AppendUint32(nil, 100000) // elements
	val = binary.LittleEndian.AppendUint32(val, 0)       // length 0
	return buildCDF(t, []cdfTestEntry{
		{summaryName, cdfDirTypeUserStream,
			sharedPropertySet(1, 2, 0, cdfVector|cdfLength32String, val, count)},
	}, cdfTestOpts{})
}

// cdfSharedStringInput has a SummaryInformation with n properties that all
// point at one string of length l. The property ids are id, id+step, ...
func cdfSharedStringInput(t testing.TB, n int, id, step uint32, l int) []byte {
	val := propString(0, strings.Repeat("A", l)).val
	return buildCDF(t, []cdfTestEntry{
		{summaryName, cdfDirTypeUserStream,
			sharedPropertySet(n, id, step, cdfLength32String, val, 0)},
	}, cdfTestOpts{noMini: true})
}

// cdfAllocBudget is the bound documented at the top of cdf.go: parsing
// allocates at most 24 bytes per input byte plus 64 KiB, and formatting the
// result at most 8 bytes per output byte.
func cdfAllocBudget(in, out int) uint64 {
	return 24*uint64(in) + 64<<10 + 8*uint64(out)
}

// cdfMeasure runs tryCDF on data and returns the bytes it allocated, the
// output and whether the output overflowed.
func cdfMeasure(m *Magic, flags Flags, data []byte) (uint64, *matchState) {
	var before, after runtime.MemStats
	ms := &matchState{m: m, flags: flags}
	runtime.ReadMemStats(&before)
	ms.tryCDF(data)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, ms
}

// checkCDFBudget fails t if tryCDF allocates more than cdfAllocBudget for
// data. A measurement is retried twice before failing, so that an
// allocation by another goroutine cannot fail the test on its own.
func checkCDFBudget(t testing.TB, m *Magic, flags Flags, data []byte) *matchState {
	t.Helper()
	var alloc, budget uint64
	var ms *matchState
	for try := 0; try < 3; try++ {
		alloc, ms = cdfMeasure(m, flags, data)
		out := len(ms.out)
		if ms.outErr {
			out = 1 << 20 // ms.printf's cap; the output was discarded
		}
		if budget = cdfAllocBudget(len(data), out); alloc <= budget {
			return ms
		}
	}
	t.Errorf("flags %v, %d byte input: tryCDF allocated %d bytes, budget %d", flags, len(data), alloc, budget)
	return ms
}

func newCDFTestMagics(t testing.TB) map[Flags]*Magic {
	ms := map[Flags]*Magic{}
	for _, f := range []Flags{0, MimeType} {
		m, err := New(WithLocation(time.UTC), WithFlags(f))
		if err != nil {
			t.Fatal(err)
		}
		ms[f] = m
	}
	return ms
}

// TestCDFAllocBounds runs the inputs of the 2026-12-10 audit (C2, C10) and
// other inputs whose declared sizes far exceed their length. Each must stay
// within the allocation budget and give libmagic 5.48's result (checked
// with scripts/golden/ref.c).
func TestCDFAllocBounds(t *testing.T) {
	magics := newCDFTestMagics(t)
	for _, tc := range []struct {
		name       string
		data       []byte
		desc, mime string
	}{
		{"C2-short-sectors", cdfC2Input(),
			"Composite Document File V2 Document, Cannot read section info", "application/x-ole-storage"},
		{"C10-master-sat", cdfC10Input(),
			"Composite Document File V2 Document, Can't read SAT", "application/x-ole-storage"},
		{"vector-expansion", cdfVectorInput(t, 100000),
			"Composite Document File V2 Document, Little Endian, Os: Windows, Version 6.1" +
				"Composite Document File V2 Document, Cannot read section info",
			"application/x-ole-storage"},
		{"vector-expansion-fails", cdfVectorInput(t, 100001),
			"Composite Document File V2 Document, Cannot read section info", "application/x-ole-storage"},
		{"shared-strings", cdfSharedStringInput(t, 3000, 2, 1, 1000), "", ""},
		{"shared-app-name", cdfSharedStringInput(t, 3000, cdfPropertyNameApp, 0, 1000), "", "application/vnd.ms-office"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for f, want := range map[Flags]string{0: tc.desc, MimeType: tc.mime} {
				ms := checkCDFBudget(t, magics[f], f, tc.data)
				if want != "" && string(ms.out) != want {
					t.Errorf("flags %v\n got: %q\nwant: %q", f, ms.out, want)
				}
			}
		})
	}
}

// cdfMutate applies one to four random edits to a copy of in: byte
// changes, header fields and table entries set to boundary values,
// truncation and duplication.
func cdfMutate(rng *rand.Rand, in []byte) []byte {
	vals := []uint32{0, 1, 2, 3, 6, 9, 12, 20, 257, 1000, 4096, 10000,
		0x7fffffff, 0x80000000, 0xfffffffd, 0xfffffffe, 0xffffffff}
	hdr := []int{44, 48, 56, 60, 64, 68, 72, 76, 80, 84}
	b := append([]byte(nil), in...)
	for n := 1 + rng.Intn(4); n > 0 && len(b) > 0; n-- {
		switch rng.Intn(6) {
		case 0:
			b[rng.Intn(len(b))] = byte(rng.Intn(256))
		case 1:
			b[rng.Intn(len(b))] ^= 1 << rng.Intn(8)
		case 2, 3:
			off := hdr[rng.Intn(len(hdr))]
			if rng.Intn(2) == 0 && len(b) >= 4 {
				off = rng.Intn(len(b)/4) * 4
			}
			v := vals[rng.Intn(len(vals))]
			if rng.Intn(4) == 0 {
				v = rng.Uint32()
			}
			if off+4 <= len(b) {
				binary.LittleEndian.PutUint32(b[off:], v)
			}
		case 4:
			if len(b) > 32 {
				// Sector sizes: 2^0 .. 2^23 (over 20 is rejected).
				binary.LittleEndian.PutUint16(b[30+2*rng.Intn(2):], uint16(rng.Intn(24)))
			}
		case 5:
			if rng.Intn(2) == 0 {
				b = b[:rng.Intn(len(b)+1)]
			} else if len(b) < 1<<20 {
				s := rng.Intn(len(b))
				b = append(b, b[s:s+rng.Intn(len(b)-s+1)]...)
			}
		}
	}
	return b
}

func cdfBoundSeeds(t testing.TB) [][]byte {
	var seeds [][]byte
	for _, tc := range cdfTestCases(t) {
		seeds = append(seeds, tc.data)
	}
	seeds = append(seeds, cdfC2Input(), cdfC10Input(), cdfVectorInput(t, 100000),
		cdfFiletimeInput(t, 0x7fffffffffffffff),
		cdfSharedStringInput(t, 300, 2, 1, 100))
	if b, err := os.ReadFile("testdata/cdf/cdf-title.doc"); err == nil {
		seeds = append(seeds, b)
	} else {
		t.Fatal(err)
	}
	return seeds
}

// TestCDFAllocMutations checks the allocation budget, and that nothing
// panics, for deterministic mutations of the test documents.
func TestCDFAllocMutations(t *testing.T) {
	n := 3000
	if testing.Short() {
		n = 300
	}
	magics := newCDFTestMagics(t)
	seeds := cdfBoundSeeds(t)
	rng := rand.New(rand.NewSource(20261210))
	for i := 0; i < n; i++ {
		data := cdfMutate(rng, seeds[rng.Intn(len(seeds))])
		for _, f := range []Flags{0, MimeType} {
			checkCDFBudget(t, magics[f], f, data)
		}
		if t.Failed() {
			t.Fatalf("mutation %d: %x", i, data[:min(len(data), 1024)])
		}
	}
}

// TestCDFBigSectors is C28: with 1 MiB sectors, a SummaryInformation of
// more than 16 short sectors is read like libmagic 5.48 does (an invented
// 16 MiB chain limit used to reject it).
func TestCDFBigSectors(t *testing.T) {
	data := cdfBigSectorInput()
	magics := newCDFTestMagics(t)
	want := map[Flags]string{
		0: "Composite Document File V2 Document, Little Endian, Os: Windows, Version 6.1" +
			", Title: Big sectors, Comments: " + strings.Repeat("x", 1000),
		MimeType: "application/vnd.ms-office",
	}
	for f, w := range want {
		if ms := checkCDFBudget(t, magics[f], f, data); string(ms.out) != w {
			t.Errorf("flags %v\n got: %q\nwant: %q", f, ms.out, w)
		}
	}
}

// TestCDFFiletimePastYear9999 is C31: libmagic 5.48 prints an uninitialised
// time for such a FILETIME, this port an explicit marker (and not a
// plausible 1970 date).
func TestCDFFiletimePastYear9999(t *testing.T) {
	m, err := New(WithLocation(time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for ft, want := range map[uint64]string{
		0x7fffffffffffffff: "*Bad* 0x7fffffffffffffff",
		0x24d8e4f1f4c00000: "*Bad* 0x24d8e4f1f4c00000", // year 10007
		0x24c0277d4c660000: "Tue Sep  8 00:00:00 9992", // accepted; libmagic 5.48 prints the same
	} {
		got, err := m.Buffer(cdfFiletimeInput(t, ft))
		if err != nil {
			t.Fatal(err)
		}
		want = "Composite Document File V2 Document, Little Endian, Os: Windows, Version 6.1" +
			", Title: Far future, Last Saved Time/Date: " + want
		if got != want {
			t.Errorf("FILETIME %#x\n got: %q\nwant: %q", ft, got, want)
		}
	}
	// The qwdate magic type shares the conversion.
	for v, want := range map[uint64]string{
		0x7fffffffffffffff:         "*Invalid datetime*",
		unixToFiletime(1268355300): "Fri Mar 12 00:55:00 2010",
	} {
		if got := fmtDatetime(v, timeWindows, time.UTC); got != want {
			t.Errorf("fmtDatetime(%#x): got %q, want %q", v, got, want)
		}
	}
}

// TestCDFVectorEndsProperties guards readPropertyInfo's shortcut of not
// recording entries after the first vector: cdfFilePropertyInfo must stop
// at any vector entry.
func TestCDFVectorEndsProperties(t *testing.T) {
	m, err := New(WithLocation(time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []uint32{cdfEmpty, cdfNull, cdfSigned16, cdfSigned32,
		cdfFloat, cdfDouble, cdfBool, cdfUnsigned32, cdfSigned64,
		cdfUnsigned64, cdfLength32String, cdfLength32WString, cdfFiletime,
		cdfClipboard} {
		for _, f := range []Flags{0, MimeType} {
			ms := &matchState{m: m, flags: f}
			info := []cdfProperty{{id: 2, typ: cdfVector | typ}}
			if r := ms.cdfFilePropertyInfo(info, nil); r != -1 {
				t.Errorf("type %#x, flags %v: got %d, want -1", cdfVector|typ, f, r)
			}
		}
	}
}

// TestCDFEntrySizes guards the per-entry sizes the allocation bound in
// cdf.go is derived from.
func TestCDFEntrySizes(t *testing.T) {
	if s := unsafe.Sizeof(cdfDirectory{}); s > cdfDirectorySize {
		t.Errorf("cdfDirectory is %d bytes, more than the %d it is decoded from", s, cdfDirectorySize)
	}
	if s := unsafe.Sizeof(cdfProperty{}); s > 48 {
		t.Errorf("cdfProperty is %d bytes, the bound assumes 48", s)
	}
}
