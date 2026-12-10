package magic

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// elfBuilder assembles small synthetic ELF images for tests.
type elfBuilder struct {
	class   int // elfClass32 / elfClass64
	big     bool
	typ     uint16
	machine uint16
	phdrs   []elfTestPhdr
	secs    []elfTestSec
	noSecs  bool // do not emit any section headers
	patch   func(b []byte)
}

type elfTestPhdr struct {
	typ   uint32
	data  []byte
	vaddr uint64
	align uint64
}

type elfTestSec struct {
	name string
	typ  uint32
	data []byte
}

// elfBO is a byte order that can also append.
type elfBO interface {
	binary.ByteOrder
	binary.AppendByteOrder
}

func (eb *elfBuilder) bo() elfBO {
	if eb.big {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

func (eb *elfBuilder) word(b []byte, v uint64) []byte {
	if eb.class == elfClass32 {
		return eb.bo().AppendUint32(b, uint32(v))
	}
	return eb.bo().AppendUint64(b, v)
}

func (eb *elfBuilder) build() []byte {
	bo := eb.bo()
	is32 := eb.class == elfClass32
	ehsize, phsize, shsize := 64, 56, 64
	if is32 {
		ehsize, phsize, shsize = 52, 32, 40
	}
	phoff := ehsize
	pos := phoff + phsize*len(eb.phdrs)
	align8 := func(n int) int { return (n + 7) &^ 7 }

	// Segment data.
	phOffsets := make([]int, len(eb.phdrs))
	for i, p := range eb.phdrs {
		pos = align8(pos)
		phOffsets[i] = pos
		pos += len(p.data)
	}
	// Section data.
	var secs []elfTestSec
	shstrndx := 0
	var shOffsets []int
	var nameOffs []int
	shoff := 0
	if !eb.noSecs {
		secs = append([]elfTestSec{{}}, eb.secs...)
		var strtab []byte
		strtab = append(strtab, 0)
		secs = append(secs, elfTestSec{name: ".shstrtab", typ: 3})
		for _, s := range secs {
			if s.name == "" {
				nameOffs = append(nameOffs, 0)
				continue
			}
			nameOffs = append(nameOffs, len(strtab))
			strtab = append(strtab, s.name...)
			strtab = append(strtab, 0)
		}
		secs[len(secs)-1].data = strtab
		shstrndx = len(secs) - 1
		for _, s := range secs {
			pos = align8(pos)
			shOffsets = append(shOffsets, pos)
			pos += len(s.data)
		}
		pos = align8(pos)
		shoff = pos
		pos += shsize * len(secs)
	}

	out := make([]byte, 0, pos)
	// ELF header.
	data := byte(1)
	if eb.big {
		data = 2
	}
	out = append(out, 0x7f, 'E', 'L', 'F', byte(eb.class), data, 1, 0)
	out = append(out, make([]byte, 8)...)
	out = bo.AppendUint16(out, eb.typ)
	out = bo.AppendUint16(out, eb.machine)
	out = bo.AppendUint32(out, 1)
	out = eb.word(out, 0) // entry
	phoffv := 0
	if len(eb.phdrs) > 0 {
		phoffv = phoff
	}
	out = eb.word(out, uint64(phoffv))
	out = eb.word(out, uint64(shoff))
	out = bo.AppendUint32(out, 0)
	out = bo.AppendUint16(out, uint16(ehsize))
	out = bo.AppendUint16(out, uint16(phsize))
	out = bo.AppendUint16(out, uint16(len(eb.phdrs)))
	out = bo.AppendUint16(out, uint16(shsize))
	out = bo.AppendUint16(out, uint16(len(secs)))
	out = bo.AppendUint16(out, uint16(shstrndx))

	// Program headers.
	for i, p := range eb.phdrs {
		off, n := uint64(phOffsets[i]), uint64(len(p.data))
		if is32 {
			out = bo.AppendUint32(out, p.typ)
			out = bo.AppendUint32(out, uint32(off))
			out = bo.AppendUint32(out, uint32(p.vaddr))
			out = bo.AppendUint32(out, uint32(p.vaddr))
			out = bo.AppendUint32(out, uint32(n))
			out = bo.AppendUint32(out, uint32(n))
			out = bo.AppendUint32(out, 4)
			out = bo.AppendUint32(out, uint32(p.align))
		} else {
			out = bo.AppendUint32(out, p.typ)
			out = bo.AppendUint32(out, 4)
			out = bo.AppendUint64(out, off)
			out = bo.AppendUint64(out, p.vaddr)
			out = bo.AppendUint64(out, p.vaddr)
			out = bo.AppendUint64(out, n)
			out = bo.AppendUint64(out, n)
			out = bo.AppendUint64(out, p.align)
		}
	}
	pad := func(to int) {
		for len(out) < to {
			out = append(out, 0)
		}
	}
	for i, p := range eb.phdrs {
		pad(phOffsets[i])
		out = append(out, p.data...)
	}
	for i, s := range secs {
		pad(shOffsets[i])
		out = append(out, s.data...)
	}
	if !eb.noSecs {
		pad(shoff)
		for i, s := range secs {
			off, n := uint64(shOffsets[i]), uint64(len(s.data))
			if i == 0 {
				off = 0
			}
			out = bo.AppendUint32(out, uint32(nameOffs[i]))
			out = bo.AppendUint32(out, s.typ)
			out = eb.word(out, 0) // flags
			out = eb.word(out, 0) // addr
			out = eb.word(out, off)
			out = eb.word(out, n)
			out = bo.AppendUint32(out, 0)
			out = bo.AppendUint32(out, 0)
			out = eb.word(out, 1)
			out = eb.word(out, 0)
		}
	}
	if eb.patch != nil {
		eb.patch(out)
	}
	return out
}

// elfNote encodes one note with 4-byte alignment.
func elfNote(bo elfBO, name string, typ uint32, desc []byte) []byte {
	var b []byte
	namesz := 0
	if name != "" {
		namesz = len(name) + 1
	}
	b = bo.AppendUint32(b, uint32(namesz))
	b = bo.AppendUint32(b, uint32(len(desc)))
	b = bo.AppendUint32(b, typ)
	if namesz > 0 {
		b = append(b, name...)
		b = append(b, 0)
	}
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = append(b, desc...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func u32s(bo elfBO, v ...uint32) []byte {
	var b []byte
	for _, x := range v {
		b = bo.AppendUint32(b, x)
	}
	return b
}

func cat(bs ...[]byte) []byte { return bytes.Join(bs, nil) }

func padTo(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	return b
}

// elfOutput runs tryELF on data as if it were a regular file.
func elfOutput(data []byte, flags Flags) (string, int, error) {
	fbuf := data
	if len(fbuf) > 7*1024*1024 {
		fbuf = fbuf[:7*1024*1024]
	}
	b := &buffer{
		fbuf:    fbuf,
		hasFile: true,
		regular: true,
		size:    int64(len(data)),
		readAt:  bytes.NewReader(data).ReadAt,
		mode:    0755,
	}
	ms := &matchState{flags: flags, mode: b.mode}
	r := ms.tryELF(b)
	return string(ms.out), r, ms.err
}

var le = binary.LittleEndian

func elfTestCases() map[string]*elfBuilder {
	gnuTag := elfNote(le, "GNU", ntGNUVersion, u32s(le, 0, 3, 2, 0))
	buildID := elfNote(le, "GNU", ntGNUBuildID, []byte{
		0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	goID := elfNote(le, "Go\x00", ntGoBuildID, []byte("abc/def"))

	dyn64 := func(kv ...uint64) []byte {
		var b []byte
		for _, v := range kv {
			b = le.AppendUint64(b, v)
		}
		return b
	}

	// Linux x86-64 core: prpsinfo (fname at 40, psargs at 56) and auxv.
	prps := make([]byte, 136)
	copy(prps[40:], "sleep")
	copy(prps[56:], "sleep 100 ")
	auxv := dyn64(atLinuxUID, 1000, atLinuxEUID, 1001, atLinuxGID, 100,
		atLinuxEGID, 101, atLinuxExecfn, 0x400000, atLinuxPlatform, 0x400010, 0, 0)
	strs := padTo("/usr/bin/sleep", 16)
	strs = append(strs, "x86_64\x00"...)

	// Linux i386 core: fname at 28, psargs at 44 (no NUL in fname).
	prps32 := make([]byte, 124)
	copy(prps32[28:], "abcdefghijklmnop")
	copy(prps32[44:], "abcdefghijklmnop -x")

	// FreeBSD core.
	fbsdPrps := make([]byte, 120)
	copy(fbsdPrps[33:], "daemon -f")
	le.PutUint32(fbsdPrps[116:], 4242)

	// NetBSD core procinfo.
	nbsdPi := make([]byte, 160)
	le.PutUint32(nbsdPi[8:], 11)   // signo
	le.PutUint32(nbsdPi[12:], 1)   // sigcode
	le.PutUint32(nbsdPi[80:], 77)  // pid
	le.PutUint32(nbsdPi[100:], 12) // euid
	le.PutUint32(nbsdPi[112:], 13) // egid
	le.PutUint32(nbsdPi[120:], 1)  // nlwps
	copy(nbsdPi[124:], "crashy\x01")
	le.PutUint32(nbsdPi[156:], 3) // siglwp

	android := cat(u32s(le, 30), padTo("r25c", 64), padTo("8775105", 64))

	return map[string]*elfBuilder{
		"rel-not-stripped": {class: elfClass64, typ: etRel, machine: emAMD64,
			secs: []elfTestSec{{".text", 1, []byte{0xc3}}, {".symtab", shtSymtab, make([]byte, 24)}}},
		"rel-debug-info": {class: elfClass64, typ: etRel, machine: emAMD64,
			secs: []elfTestSec{{".debug_info", 1, []byte{1, 2}}, {".text", 1, []byte{0xc3}}}},
		"rel-stripped-32be": {class: elfClass32, big: true, typ: etRel, machine: 8,
			secs: []elfTestSec{{".text", 1, []byte{0, 0, 0, 0}}}},
		"exec-notes-sections": {class: elfClass64, typ: etExec, machine: emAMD64,
			phdrs: []elfTestPhdr{{typ: ptInterp, data: []byte("/lib64/ld-linux-x86-64.so.2\x00")},
				{typ: ptDynamic, data: dyn64(dtNeeded, 1, 0, 0)}},
			secs: []elfTestSec{{".note.go.buildid", shtNote, goID}, {".note.ABI-tag", shtNote, gnuTag},
				{".note.gnu.build-id", shtNote, buildID}}},
		"exec-notes-phdr": {class: elfClass64, typ: etExec, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, data: cat(buildID, gnuTag), align: 4}}},
		"static-pie": {class: elfClass64, typ: etDyn, machine: emAMD64,
			phdrs: []elfTestPhdr{{typ: ptDynamic, data: dyn64(dtFlags1, df1PIE, 0, 0)}},
			secs:  []elfTestSec{{".text", 1, []byte{0xc3}}}},
		"empty-interp": {class: elfClass32, typ: etExec, machine: em386,
			phdrs: []elfTestPhdr{{typ: ptInterp, data: []byte{0}}},
			secs:  []elfTestSec{{".text", 1, []byte{0xc3}}}},
		"invalid-note-align": {class: elfClass64, typ: etExec, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, data: gnuTag, align: 2}}},
		"netbsd": {class: elfClass64, typ: etExec, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: cat(
				elfNote(le, "NetBSD", ntNetBSDVersion, u32s(le, 999001000)),
				elfNote(le, "PaX", ntNetBSDPax, u32s(le, 0x12)),
				elfNote(le, "NetBSD", ntNetBSDMarch, []byte("earmv7hf\x00")),
				elfNote(le, "NetBSD", ntNetBSDEmulation, []byte("netbsd\x00")),
				elfNote(le, "NetBSD", 99, nil))}}},
		"netbsd-old": {class: elfClass32, typ: etExec, machine: em386, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: elfNote(le, "NetBSD", ntNetBSDVersion, u32s(le, 106130000))}}},
		"freebsd": {class: elfClass64, typ: etExec, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: elfNote(le, "FreeBSD", ntFreeBSDVersion, u32s(le, 1400097))}}},
		"freebsd-old": {class: elfClass32, typ: etExec, machine: em386, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: elfNote(le, "FreeBSD", ntFreeBSDVersion, u32s(le, 430000))}}},
		"openbsd": {class: elfClass64, typ: etDyn, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: elfNote(le, "OpenBSD", ntOpenBSDVersion, u32s(le, 0))}}},
		"dragonfly": {class: elfClass64, typ: etExec, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: elfNote(le, "DragonFly", ntDragonFlyVersion, u32s(le, 600401))}}},
		"suse": {class: elfClass64, typ: etExec, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: elfNote(le, "SuSE", ntGNUVersion, []byte{9, 1})}}},
		"android": {class: elfClass64, typ: etDyn, machine: 183, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: cat(
				elfNote(le, "Android", ntAndroidVersion, android),
				elfNote(le, "Android", ntAndroidMemtag, u32s(le, 0x0e)))}}},
		"hurd-md5": {class: elfClass32, big: true, typ: etExec, machine: 20, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: cat(
				elfNote(binary.BigEndian, "GNU", ntGNUVersion, u32s(binary.BigEndian, 1, 0, 0, 1)),
				elfNote(binary.BigEndian, "GNU", ntGNUBuildID, padTo("0123456789abcdef", 16)))}}},
		"core-linux": {class: elfClass64, typ: etCore, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, data: cat(
				elfNote(le, "CORE", 1, make([]byte, 336)),
				elfNote(le, "CORE", ntPrpsinfo, prps),
				elfNote(le, "CORE", ntAuxv, auxv))},
				{typ: 1, data: strs, vaddr: 0x400000}}},
		"core-freebsd": {class: elfClass64, typ: etCore, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, data: elfNote(le, "FreeBSD", ntPrpsinfo, fbsdPrps)}}},
		"core-netbsd": {class: elfClass64, typ: etCore, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, data: elfNote(le, "NetBSD-CORE", ntNetBSDCoreProcinfo, nbsdPi)}}},
		"core-linux32": {class: elfClass32, typ: etCore, machine: em386, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, data: elfNote(le, "CORE", ntPrpsinfo, prps32)}}},
		"xxhash-cmodel": {class: elfClass64, typ: etExec, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: cat(
				elfNote(le, "GNU", ntGNUBuildID, []byte{1, 2, 3, 4, 5, 6, 7, 8}),
				elfNote(le, "NetBSD", ntNetBSDCmodel, []byte("medlow")))}}},
		"core-header-only": {class: elfClass32, typ: etCore, machine: em386, noSecs: true},
		"sunw-cap": {class: elfClass64, typ: etExec, machine: emAMD64,
			phdrs: []elfTestPhdr{{typ: 1, data: []byte{0}}},
			secs: []elfTestSec{{".SUNW_cap", shtSunwCap, dyn64(caSunwHW1, 0x1801, caSunwSF1, 3,
				caSunwHW1, 0x80000000, 7, 9, 0, 0)}}},
		"unknown-class": {class: 3, typ: etExec, patch: func(b []byte) {}},
		"too-many-phdrs": {class: elfClass64, typ: etExec, machine: emAMD64,
			patch: func(b []byte) { le.PutUint16(b[56:], 5000) }},
		"corrupt-phentsize": {class: elfClass64, typ: etExec, machine: emAMD64,
			phdrs: []elfTestPhdr{{typ: 1, data: []byte{0}}},
			patch: func(b []byte) { le.PutUint16(b[54:], 12) }},
		"corrupt-shentsize": {class: elfClass32, typ: etRel, machine: em386,
			secs:  []elfTestSec{{".text", 1, []byte{0}}},
			patch: func(b []byte) { le.PutUint16(b[46:], 12) }},
		"bad-note-namesz": {class: elfClass64, typ: etExec, machine: emAMD64, noSecs: true,
			phdrs: []elfTestPhdr{{typ: ptNote, align: 4, data: u32s(le, 0x80000001, 0, 1, 0)}}},
		"note-exceeds-file": {class: elfClass64, typ: etRel, machine: emAMD64,
			secs: []elfTestSec{{".note", shtNote, gnuTag}},
			patch: func(b []byte) {
				// Section 1 header: size field.
				shoff := le.Uint64(b[40:])
				le.PutUint64(b[shoff+64+32:], 1<<20)
			}},
		"too-many-notes": {class: elfClass64, typ: etExec, machine: emAMD64,
			secs: []elfTestSec{{".note", shtNote, bytes.Repeat(elfNote(le, "X", 1, nil), 300)}}},
	}
}

// Expected tryELF output, verified against file(1) 5.48 built from
// upstream sources (the part of its output after the soft magic
// description).
var elfExpected = map[string]string{
	"android":             ", for Android 30, built by NDK r25c (8775105), Android Memtag: async,sync,heap, statically linked, no section header",
	"bad-note-namesz":     ", bad note name size 0x80000001, statically linked, no section header",
	"core-freebsd":        ", FreeBSD-style, from 'daemon -f', pid=4242",
	"core-linux":          ", SVR4-style, from 'sleep 100', real uid: 1000, effective uid: 1001, real gid: 100, effective gid: 101, execfn: '/usr/bin/sleep', platform: 'x86_64'",
	"core-linux32":        ", SVR4-style, from 'efghijklmnopabcdefghijklmnop -x'",
	"core-netbsd":         ", NetBSD-style, from 'crashy\\001', pid=77, uid=12, gid=13, nlwps=1, lwp=3 (signal 11/code 1)",
	"core-header-only":    "",
	"corrupt-phentsize":   ", corrupted program header size, stripped",
	"corrupt-shentsize":   ", corrupted section header size",
	"dragonfly":           ", for DragonFly 6.0.401, statically linked, no section header",
	"empty-interp":        ", statically linked, interpreter *empty*, stripped",
	"exec-notes-phdr":     ", BuildID[sha1]=deadbeef000102030405060708090a0b0c0d0e0f, for GNU/Linux 3.2.0, statically linked, no section header",
	"exec-notes-sections": ", dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, Go BuildID=abc/def, for GNU/Linux 3.2.0, BuildID[sha1]=deadbeef000102030405060708090a0b0c0d0e0f, stripped",
	"freebsd":             ", for FreeBSD 14.0 (1400097), statically linked, no section header",
	"freebsd-old":         ", for FreeBSD 4.3, statically linked, no section header",
	"hurd-md5":            ", for GNU/Hurd 0.0.1, BuildID[md5/uuid]=30313233343536373839616263646566, statically linked, no section header",
	"invalid-note-align":  ", invalid note alignment 0x2, for GNU/Linux 3.2.0, statically linked, no section header",
	"netbsd":              ", for NetBSD 9.99.10, PaX: -mprotect,+ASLR, compiled for: earmv7hf, emulation:: netbsd, note=99, statically linked, no section header",
	"netbsd-old":          ", for NetBSD 1.6M, statically linked, no section header",
	"note-exceeds-file":   ", note offset/size 0x40+0x100000 exceeds file size 0x138",
	"openbsd":             ", for OpenBSD, statically linked, no section header",
	"rel-debug-info":      ", with debug_info, not stripped",
	"rel-not-stripped":    ", not stripped",
	"rel-stripped-32be":   ", stripped",
	"static-pie":          ", static-pie linked, stripped",
	"sunw-cap":            ", statically linked, with unknown capability 0x7 = 0x9, stripped, uses FPU SSE SSE2 unknown hardware capability 0x80000000, uses frame pointer",
	"suse":                ", for SuSE 9.1, statically linked, no section header",
	"too-many-notes":      ", no program header, stripped, too many notes (256)",
	"too-many-phdrs":      ", too many program (5000)",
	"unknown-class":       ", unknown class 3",
	"xxhash-cmodel":       ", BuildID[xxHash]=0102030405060708, compiler model: medlow, statically linked, no section header",
}

func TestTryELF(t *testing.T) {
	for name, eb := range elfTestCases() {
		want, ok := elfExpected[name]
		if !ok {
			t.Errorf("%s: no expectation", name)
			continue
		}
		t.Run(name, func(t *testing.T) {
			got, _, err := elfOutput(eb.build(), 0)
			if err != nil {
				t.Fatalf("error: %v", err)
			}
			if got != want {
				t.Errorf("\n got: %q\nwant: %q", got, want)
			}
		})
	}
}

func TestTryELFMime(t *testing.T) {
	for name, eb := range elfTestCases() {
		got, _, _ := elfOutput(eb.build(), MimeType)
		if got != "" {
			t.Errorf("%s: got %q, want no output", name, got)
		}
	}
}

func TestTryELFNotELF(t *testing.T) {
	for _, d := range [][]byte{
		[]byte("\x7fELF"),
		[]byte("\x7fELF\x02\x01\x01"),
		[]byte("hello, world, this is not an ELF file at all........................"),
	} {
		got, r, err := elfOutput(d, 0)
		if got != "" || r != 0 || err != nil {
			t.Errorf("%q: got %q %d %v", d, got, r, err)
		}
	}
}

// TestELFGoBinaries builds real executables with the Go toolchain and
// checks the ELF-derived parts of the description.
func TestELFGoBinaries(t *testing.T) {
	if testing.Short() {
		t.Skip("builds binaries")
	}
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		t.Skip("go toolchain not found")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(src, "go.mod"), []byte("module hello\n\ngo 1.21\n"), 0o644)
	os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\n\nfunc main() { println(\"hi\") }\n"), 0o644)
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		arch, mode string
		ldflags    string
		want       []string
		suffix     string
	}{
		{"amd64", "", "", []string{"ELF 64-bit LSB executable, x86-64", ", statically linked, "}, ", with debug_info, not stripped"},
		{"amd64", "", "-s -w", []string{"ELF 64-bit LSB executable, x86-64", ", statically linked, "}, ", stripped"},
		{"arm64", "", "", []string{"ARM aarch64", ", statically linked, "}, ", with debug_info, not stripped"},
		{"arm64", "", "-s -w", []string{"ARM aarch64", ", statically linked, "}, ", stripped"},
		{"amd64", "pie", "-s -w", []string{"pie executable", ", dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, "}, ", stripped"},
	}
	for _, c := range cases {
		out := filepath.Join(dir, c.arch+c.mode+strings.ReplaceAll(c.ldflags, " ", ""))
		args := []string{"build", "-o", out}
		if c.mode != "" {
			args = append(args, "-buildmode="+c.mode)
		}
		if c.ldflags != "" {
			args = append(args, "-ldflags="+c.ldflags)
		}
		cmd := exec.Command(goBin, append(args, ".")...)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+c.arch, "CGO_ENABLED=0", "GOFLAGS=")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, b)
		}
		got, err := m.File(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q does not contain %q", out, got, w)
			}
		}
		// Which build ID notes a Go binary has, and in which order,
		// depends on the toolchain: libmagic 5.48 prints "Go BuildID="
		// and "BuildID[sha1]=" for go 1.27 output and only the second
		// for go 1.25 output. One of them follows the linking.
		last := c.want[len(c.want)-1]
		rest := got[strings.Index(got, last)+len(last):]
		if !strings.HasPrefix(rest, "Go BuildID=") && !strings.HasPrefix(rest, "BuildID[sha1]=") {
			t.Errorf("%s: %q has no build ID after %q", out, got, last)
		}
		if !strings.HasSuffix(got, c.suffix) {
			t.Errorf("%s: %q does not end with %q", out, got, c.suffix)
		}
	}
}

func FuzzELF(f *testing.F) {
	for _, eb := range elfTestCases() {
		f.Add(eb.build())
	}
	for _, d := range elfMutationSeeds() {
		f.Add(d)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, fl := range []Flags{0, MimeType} {
			out, _, _ := elfOutput(data, fl)
			if len(out) > 1024*1024 {
				t.Fatalf("output too large: %d", len(out))
			}
			// The work budget holds for every input, with the
			// data in memory and with most of it behind readAt.
			for _, keep := range []int{len(data), 256} {
				_, _, _, st := elfMeasureBuf(data[:min(len(data), keep)],
					bytes.NewReader(data), int64(len(data)), fl)
				checkELFBudget(t, "fuzz", st, true)
			}
		}
	})
}
