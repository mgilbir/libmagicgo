// Go port of readelf.c from file(1).
//
// Copyright (c) Christos Zoulas 2003, 2008.
// Copyright (c) Ian F. Darwin 1986-1995.
// Software written by Ian F. Darwin and others; maintained 1995-present by
// Christos Zoulas and others.
//
// Distributed under the BSD license reproduced in magic/COPYING.

package magic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// Limits (upstream ms->elf_*_max defaults).
const (
	elfPhnumMax  = 2048
	elfShnumMax  = 32768
	elfNotesMax  = 256
	elfShsizeMax = 128 * 1024 * 1024
)

const (
	elfNBufSize    = 2024
	elfSizeUnknown = -1
)

// ELF constants (readelf.h).
const (
	elfClass32 = 1
	elfClass64 = 2

	etRel  = 1
	etExec = 2
	etDyn  = 3
	etCore = 4

	emSparc       = 2
	em386         = 3
	emSparc32Plus = 18
	emSparcV9     = 43
	emIA64        = 50
	emAMD64       = 62

	shtSymtab   = 2
	shtNote     = 7
	shtSunwCap  = 0x6ffffff5
	ptDynamic   = 2
	ptInterp    = 3
	ptNote      = 4
	dtNeeded    = 1
	dtFlags1    = 0x6ffffffb
	df1PIE      = 0x08000000
	caSunwNull  = 0
	caSunwHW1   = 1
	caSunwSF1   = 2
	sf1FPKnown  = 0x01
	sf1FPUsed   = 0x02
	sf1SunwMask = 0x03

	ntPrpsinfo = 3
	ntAuxv     = 6

	ntNetBSDCoreProcinfo = 1
	ntNetBSDVersion      = 1
	ntNetBSDEmulation    = 2
	ntNetBSDPax          = 3
	ntNetBSDMarch        = 5
	ntNetBSDCmodel       = 6
	ntFreeBSDVersion     = 1
	ntOpenBSDVersion     = 1
	ntDragonFlyVersion   = 1
	ntGNUVersion         = 1
	ntGNUBuildID         = 3
	ntGoBuildID          = 4
	ntAndroidVersion     = 1
	ntAndroidMemtag      = 4

	gnuOSLinux    = 0
	gnuOSHurd     = 1
	gnuOSSolaris  = 2
	gnuOSKFreeBSD = 3
	gnuOSKNetBSD  = 4

	atLinuxUID      = 11
	atLinuxEUID     = 12
	atLinuxGID      = 13
	atLinuxEGID     = 14
	atLinuxPlatform = 15
	atLinuxExecfn   = 31
)

const (
	osStyleSVR4    = 0
	osStyleFreeBSD = 1
	osStyleNetBSD  = 2
)

var osStyleNames = [...]string{"SVR4", "FreeBSD", "NetBSD"}

const (
	flagsCoreStyle          = 0x0003
	flagsDidCore            = 0x0004
	flagsDidOSNote          = 0x0008
	flagsDidBuildID         = 0x0010
	flagsDidCoreStyle       = 0x0020
	flagsDidNetBSDPax       = 0x0040
	flagsDidNetBSDMarch     = 0x0080
	flagsDidNetBSDCmodel    = 0x0100
	flagsDidNetBSDEmulation = 0x0200
	flagsDidNetBSDUnknown   = 0x0400
	flagsDidAndroidMemtag   = 0x0800
	flagsIsCore             = 0x1000
	flagsDidAuxv            = 0x2000
)

var prpsoffsets32 = [...]uint64{100, 84, 44, 28, 48, 32, 8}
var prpsoffsets64 = [...]uint64{136, 120, 56, 40, 16}

type capDesc struct {
	mask uint64
	name string
}

var capDescSparc = []capDesc{
	{0x0001, "MUL32"},
	{0x0002, "DIV32"},
	{0x0004, "FSMULD"},
	{0x0008, "V8PLUS"},
	{0x0010, "POPC"},
	{0x0020, "VIS"},
	{0x0040, "VIS2"},
	{0x0080, "ASI_BLK_INIT"},
	{0x0100, "FMAF"},
	{0x4000, "FJFMAU"},
	{0x8000, "IMA"},
}

var capDesc386 = []capDesc{
	{0x00000001, "FPU"},
	{0x00000002, "TSC"},
	{0x00000004, "CX8"},
	{0x00000008, "SEP"},
	{0x00000010, "AMD_SYSC"},
	{0x00000020, "CMOV"},
	{0x00000040, "MMX"},
	{0x00000080, "AMD_MMX"},
	{0x00000100, "AMD_3DNow"},
	{0x00000200, "AMD_3DNowx"},
	{0x00000400, "FXSR"},
	{0x00000800, "SSE"},
	{0x00001000, "SSE2"},
	{0x00002000, "PAUSE"},
	{0x00004000, "SSE3"},
	{0x00008000, "MON"},
	{0x00010000, "CX16"},
	{0x00020000, "AHF"},
	{0x00040000, "TSCP"},
	{0x00080000, "AMD_SSE4A"},
	{0x00100000, "POPCNT"},
	{0x00200000, "AMD_LZCNT"},
	{0x00400000, "SSSE3"},
	{0x00800000, "SSE4.1"},
	{0x01000000, "SSE4.2"},
}

// elfFile carries the state upstream passes around as clazz, swap, fd,
// flags and notecount.
type elfFile struct {
	ms        *matchState
	b         *buffer
	fbufOnly  bool // no usable readAt: serve reads from fbuf
	clazz     int
	bo        binary.ByteOrder
	fsize     int64
	flags     int
	notecount uint16
	seekPos   int64 // file position for the read(2) emulation
}

// pread emulates pread(2): it returns the number of bytes read (short at
// end of file) or -1 on error.
func (e *elfFile) pread(p []byte, off int64) int {
	if off < 0 {
		return -1
	}
	fb := e.b.fbuf
	if e.fbufOnly || (off <= int64(len(fb)) && int64(len(p)) <= int64(len(fb))-off) {
		if off >= int64(len(fb)) {
			return 0
		}
		return copy(p, fb[off:])
	}
	n, err := e.b.readAt(p, off)
	if n > 0 || err == nil || errors.Is(err, io.EOF) {
		return n
	}
	return -1
}

func (e *elfFile) u16(b []byte) uint16 { return e.bo.Uint16(b) }
func (e *elfFile) u32(b []byte) uint32 { return e.bo.Uint32(b) }
func (e *elfFile) u64(b []byte) uint64 { return e.bo.Uint64(b) }

// word reads a class-dependent word (Elf32_Word / Elf64_Xword).
func (e *elfFile) word(b []byte) uint64 {
	if e.clazz == elfClass32 {
		return uint64(e.u32(b))
	}
	return e.u64(b)
}

func (e *elfFile) printf(format string, args ...any) int {
	if e.ms.flags&Mime != 0 {
		return 1
	}
	return e.rawPrintf(format, args...)
}

// rawPrintf is file_printf (not suppressed in MIME mode).
func (e *elfFile) rawPrintf(format string, args ...any) int {
	if e.ms.outErr {
		return 0
	}
	e.ms.printf(fmt.Sprintf(format, args...))
	if e.ms.outErr {
		return -1
	}
	return 0
}

// errorf is file_error(): like upstream, the message is appended to
// whatever was printed so far.
func (e *elfFile) errorf(format string, args ...any) {
	if e.ms.err != nil {
		return
	}
	msg := fmt.Sprintf(format, args...)
	if len(e.ms.out) > 0 {
		msg = string(e.ms.out) + " " + msg
	}
	e.ms.setErr(errors.New(msg))
}

func (e *elfFile) toomany(name string, num int) int {
	if e.printf(", too many %s (%d)", name, num) == -1 {
		return -1
	}
	return 1
}

// hexAlt formats like C's "%#x" (no prefix for zero).
func hexAlt(v uint64) string {
	if v == 0 {
		return "0"
	}
	return "0x" + strconv.FormatUint(v, 16)
}

// copystr emulates file_copystr() followed by printing with %s.
func copystr(blen int, width uint64, s []byte) []byte {
	if width >= uint64(blen) {
		width = uint64(blen - 1)
	}
	if width > uint64(len(s)) {
		width = uint64(len(s))
	}
	return cstr(s[:width])
}

// cstrN emulates printf("%.Ns") of a NUL-terminated buffer.
func cstrN(s []byte, n int) []byte {
	s = cstr(s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// elfPrintable is file_printable() with an explicit buffer size.
func elfPrintable(str []byte, bufsiz int, raw bool) string {
	var b []byte
	eptr := bufsiz - 1
	for _, c := range str {
		if c == 0 || len(b) >= eptr {
			break
		}
		if raw || cIsPrint(c) {
			b = append(b, c)
			continue
		}
		if len(b) >= eptr-3 {
			break
		}
		b = append(b, '\\', '0'+(c>>6)&7, '0'+(c>>3)&7, '0'+c&7)
	}
	return string(b)
}

// Program header accessors.
type elfPhdr struct {
	typ    uint32
	offset int64
	vaddr  uint64
	filesz uint64
	align  uint64
}

func (e *elfFile) phSize() int {
	if e.clazz == elfClass32 {
		return 32
	}
	return 56
}

func (e *elfFile) readPhdr(off int64) (elfPhdr, bool) {
	var buf [56]byte
	n := e.phSize()
	if e.pread(buf[:n], off) < n {
		return elfPhdr{}, false
	}
	var ph elfPhdr
	var rawVaddr, rawAlign []byte
	if e.clazz == elfClass32 {
		ph.typ = e.u32(buf[0:])
		ph.offset = int64(e.u32(buf[4:]))
		rawVaddr = buf[8:12]
		ph.vaddr = uint64(e.u32(rawVaddr))
		ph.filesz = uint64(e.u32(buf[16:]))
		rawAlign = buf[28:32]
		ph.align = uint64(e.u32(rawAlign))
	} else {
		ph.typ = e.u32(buf[0:])
		ph.offset = int64(e.u64(buf[8:]))
		rawVaddr = buf[16:24]
		ph.vaddr = e.u64(rawVaddr)
		ph.filesz = e.u64(buf[32:])
		rawAlign = buf[48:56]
		ph.align = e.u64(rawAlign)
	}
	if ph.vaddr == 0 {
		ph.vaddr = 4
	}
	if ph.align == 0 {
		ph.align = 4
	}
	return ph, true
}

// Section header accessors.
type elfShdr struct {
	name   uint32
	typ    uint32
	offset int64
	size   uint64
}

func (e *elfFile) shSize() int {
	if e.clazz == elfClass32 {
		return 40
	}
	return 64
}

func (e *elfFile) readShdr(off int64) (elfShdr, bool) {
	var buf [64]byte
	n := e.shSize()
	if e.pread(buf[:n], off) < n {
		return elfShdr{}, false
	}
	var sh elfShdr
	sh.name = e.u32(buf[0:])
	sh.typ = e.u32(buf[4:])
	if e.clazz == elfClass32 {
		sh.offset = int64(e.u32(buf[16:]))
		sh.size = uint64(e.u32(buf[20:]))
	} else {
		sh.offset = int64(e.u64(buf[24:]))
		sh.size = e.u64(buf[32:])
	}
	return sh, true
}

func (e *elfFile) dophnCore(off int64, num int, size uint64) int {
	if e.ms.flags&Mime != 0 {
		return 0
	}
	if num == 0 {
		if e.printf(", no program header") == -1 {
			return -1
		}
		return 0
	}
	if size != uint64(e.phSize()) {
		if e.printf(", corrupted program header size") == -1 {
			return -1
		}
		return 0
	}
	phOff, phNum := off, num
	var nbuf [elfNBufSize]byte
	for ; num > 0; num-- {
		ph, ok := e.readPhdr(off)
		if !ok {
			if e.printf(", can't read elf program headers at %d", off) == -1 {
				return -1
			}
			return 0
		}
		off += int64(size)
		if e.fsize != elfSizeUnknown && ph.offset > e.fsize {
			continue
		}
		if ph.typ != ptNote {
			continue
		}
		l := uint64(len(nbuf))
		if ph.filesz < l {
			l = ph.filesz
		}
		bufsize := e.pread(nbuf[:l], ph.offset)
		if bufsize == -1 {
			if e.printf(" can't read note section at %d", ph.offset) == -1 {
				return -1
			}
			return 0
		}
		var offset uint64
		for {
			if offset >= uint64(bufsize) {
				break
			}
			offset = e.donote(nbuf[:bufsize], offset, 4, phOff, phNum)
			if offset == 0 {
				break
			}
		}
	}
	return 0
}

func (e *elfFile) doNoteNetBSDVersion(v []byte) int {
	desc := e.u32(v)
	if e.printf(", for NetBSD") == -1 {
		return -1
	}
	if desc > 100000000 {
		verPatch := (desc / 100) % 100
		verRel := (desc / 10000) % 100
		verMin := (desc / 1000000) % 100
		verMaj := desc / 100000000
		if e.printf(" %d.%d", verMaj, verMin) == -1 {
			return -1
		}
		if verMaj >= 9 {
			verPatch += 100 * verRel
			verRel = 0
		}
		if verRel == 0 && verPatch != 0 {
			if e.printf(".%d", verPatch) == -1 {
				return -1
			}
		} else if verRel != 0 {
			for verRel > 26 {
				if e.printf("Z") == -1 {
					return -1
				}
				verRel -= 26
			}
			if e.printf("%c", rune('A'+verRel-1)) == -1 {
				return -1
			}
		}
	}
	return 0
}

func (e *elfFile) doNoteFreeBSDVersion(v []byte) int {
	desc := e.u32(v)
	if e.printf(", for FreeBSD") == -1 {
		return -1
	}
	d := int32(desc) // printed with %d
	if desc == 460002 {
		if e.printf(" 4.6.2") == -1 {
			return -1
		}
	} else if desc < 460100 {
		if e.printf(" %d.%d", desc/100000, desc/10000%10) == -1 {
			return -1
		}
		if desc/1000%10 > 0 {
			if e.printf(".%d", desc/1000%10) == -1 {
				return -1
			}
		}
		if desc%1000 > 0 || desc%100000 == 0 {
			if e.printf(" (%d)", d) == -1 {
				return -1
			}
		}
	} else if desc < 500000 {
		if e.printf(" %d.%d", desc/100000, desc/10000%10+desc/1000%10) == -1 {
			return -1
		}
		if desc/100%10 > 0 {
			if e.printf(" (%d)", d) == -1 {
				return -1
			}
		} else if desc/10%10 > 0 {
			if e.printf(".%d", desc/10%10) == -1 {
				return -1
			}
		}
	} else {
		if e.printf(" %d.%d", desc/100000, desc/1000%100) == -1 {
			return -1
		}
		if desc/100%10 > 0 || desc%100000/100 == 0 {
			if e.printf(" (%d)", d) == -1 {
				return -1
			}
		} else if desc/10%10 > 0 {
			if e.printf(".%d", desc/10%10) == -1 {
				return -1
			}
		}
	}
	return 0
}

// nameEquals is NAMEEQUALS(): the note name, including its NUL, is v.
func nameEquals(nbuf []byte, noff uint64, namesz uint32, v string) bool {
	if uint64(namesz) != uint64(len(v))+1 {
		return false
	}
	n := nbuf[noff : noff+uint64(namesz)]
	return string(n[:len(v)]) == v && n[len(v)] == 0
}

func (e *elfFile) doBidNote(nbuf []byte, typ, namesz, descsz uint32, noff, doff uint64) int {
	if nameEquals(nbuf, noff, namesz, "GNU") && typ == ntGNUBuildID &&
		descsz >= 4 && descsz <= 20 {
		e.flags |= flagsDidBuildID
		var btype string
		switch descsz {
		case 8:
			btype = "xxHash"
		case 16:
			btype = "md5/uuid"
		case 20:
			btype = "sha1"
		default:
			btype = "unknown"
		}
		if e.printf(", BuildID[%s]=", btype) == -1 {
			return -1
		}
		for _, c := range nbuf[doff : doff+uint64(descsz)] {
			if e.printf("%02x", c) == -1 {
				return -1
			}
		}
		return 1
	}
	if namesz == 4 && string(nbuf[noff:noff+3]) == "Go\x00" &&
		typ == ntGoBuildID && descsz < 128 {
		if e.printf(", Go BuildID=%s",
			copystr(256, uint64(descsz), nbuf[doff:doff+uint64(descsz)])) == -1 {
			return -1
		}
		return 1
	}
	return 0
}

func (e *elfFile) doOSNote(nbuf []byte, typ, namesz, descsz uint32, noff, doff uint64) int {
	if nameEquals(nbuf, noff, namesz, "SuSE") && typ == ntGNUVersion && descsz == 2 {
		e.flags |= flagsDidOSNote
		if e.printf(", for SuSE %d.%d", nbuf[doff], nbuf[doff+1]) == -1 {
			return -1
		}
		return 1
	}

	if nameEquals(nbuf, noff, namesz, "GNU") && typ == ntGNUVersion && descsz == 16 {
		d := nbuf[doff:]
		e.flags |= flagsDidOSNote
		if e.printf(", for GNU/") == -1 {
			return -1
		}
		var os string
		switch e.u32(d[0:]) {
		case gnuOSLinux:
			os = "Linux"
		case gnuOSHurd:
			os = "Hurd"
		case gnuOSSolaris:
			os = "Solaris"
		case gnuOSKFreeBSD:
			os = "kFreeBSD"
		case gnuOSKNetBSD:
			os = "kNetBSD"
		default:
			os = "<unknown>"
		}
		if e.printf("%s", os) == -1 {
			return -1
		}
		if e.printf(" %d.%d.%d", int32(e.u32(d[4:])), int32(e.u32(d[8:])),
			int32(e.u32(d[12:]))) == -1 {
			return -1
		}
		return 1
	}

	if nameEquals(nbuf, noff, namesz, "NetBSD") && typ == ntNetBSDVersion && descsz == 4 {
		e.flags |= flagsDidOSNote
		if e.doNoteNetBSDVersion(nbuf[doff:]) == -1 {
			return -1
		}
		return 1
	}

	if nameEquals(nbuf, noff, namesz, "FreeBSD") && typ == ntFreeBSDVersion && descsz == 4 {
		e.flags |= flagsDidOSNote
		if e.doNoteFreeBSDVersion(nbuf[doff:]) == -1 {
			return -1
		}
		return 1
	}

	if nameEquals(nbuf, noff, namesz, "OpenBSD") && typ == ntOpenBSDVersion && descsz == 4 {
		e.flags |= flagsDidOSNote
		if e.printf(", for OpenBSD") == -1 {
			return -1
		}
		return 1
	}

	if nameEquals(nbuf, noff, namesz, "DragonFly") && typ == ntDragonFlyVersion && descsz == 4 {
		e.flags |= flagsDidOSNote
		if e.printf(", for DragonFly") == -1 {
			return -1
		}
		desc := e.u32(nbuf[doff:])
		// Matches FILE5_48 (later upstream changed this to
		// desc/100000, desc/100%100, desc%100).
		if e.printf(" %d.%d.%d", desc/100000, desc/10000%10, desc%10000) == -1 {
			return -1
		}
		return 1
	}

	if nameEquals(nbuf, noff, namesz, "Android") && typ == ntAndroidVersion && descsz >= 4 {
		e.flags |= flagsDidOSNote
		api := int32(e.u32(nbuf[doff:]))
		if e.printf(", for Android %d", api) == -1 {
			return -1
		}
		if descsz >= 4+64+64 {
			if e.printf(", built by NDK %s (%s)",
				cstrN(nbuf[doff+4:doff+4+64], 64),
				cstrN(nbuf[doff+4+64:doff+4+128], 64)) == -1 {
				return -1
			}
		}
	}
	return 0
}

func (e *elfFile) doBitsNote(desc uint32, title string, names []string) int {
	if desc != 0 && e.printf("%s", title) == -1 {
		return -1
	}
	did := false
	for i, n := range names {
		if (1<<uint(i))&desc == 0 {
			continue
		}
		sep := ""
		if did {
			sep = ","
		}
		did = true
		if e.printf("%s%s", sep, n) == -1 {
			return -1
		}
	}
	return 1
}

func (e *elfFile) doPaxNote(nbuf []byte, typ, namesz, descsz uint32, noff, doff uint64) int {
	if nameEquals(nbuf, noff, namesz, "PaX") && typ == ntNetBSDPax && descsz == 4 {
		e.flags |= flagsDidNetBSDPax
		return e.doBitsNote(e.u32(nbuf[doff:]), ", PaX: ", []string{
			"+mprotect", "-mprotect", "+segvguard", "-segvguard", "+ASLR", "-ASLR",
		})
	}
	return 0
}

func (e *elfFile) doMemtagNote(nbuf []byte, typ, namesz, descsz uint32, noff, doff uint64) int {
	if nameEquals(nbuf, noff, namesz, "Android") && typ == ntAndroidMemtag && descsz == 4 {
		e.flags |= flagsDidAndroidMemtag
		return e.doBitsNote(e.u32(nbuf[doff:]), ", Android Memtag: ", []string{
			"none", "async", "sync", "heap", "stack",
		})
	}
	return 0
}

func isQuote(c byte) bool { return c == '\'' || c == '"' || c == '`' }

func (e *elfFile) prpsoffsets() []uint64 {
	if e.clazz == elfClass32 {
		return prpsoffsets32[:]
	}
	return prpsoffsets64[:]
}

func (e *elfFile) doCoreNote(nbuf []byte, typ, namesz, descsz uint32, noff, doff uint64) int {
	size := uint64(len(nbuf))
	name := nbuf[noff : noff+uint64(namesz)]
	osStyle := -1
	if (namesz == 4 && string(name) == "CORE") || nameEquals(nbuf, noff, namesz, "CORE") {
		osStyle = osStyleSVR4
	}
	if nameEquals(nbuf, noff, namesz, "FreeBSD") {
		osStyle = osStyleFreeBSD
	}
	if namesz >= 11 && string(name[:11]) == "NetBSD-CORE" {
		osStyle = osStyleNetBSD
	}

	if osStyle != -1 && e.flags&flagsDidCoreStyle == 0 {
		if e.printf(", %s-style", osStyleNames[osStyle]) == -1 {
			return -1
		}
		e.flags |= flagsDidCoreStyle
		e.flags |= osStyle
	}

	switch osStyle {
	case osStyleNetBSD:
		if typ == ntNetBSDCoreProcinfo {
			var pi [160]byte
			copy(pi[:], nbuf[doff:doff+uint64(descsz)])
			nm := elfPrintable(pi[124:156], 512, e.ms.flags&Raw != 0)
			if len(nm) > 31 {
				nm = nm[:31]
			}
			if e.printf(", from '%s', pid=%d, uid=%d, gid=%d, nlwps=%d, lwp=%d (signal %d/code %d)",
				nm, e.u32(pi[80:]), e.u32(pi[100:]), e.u32(pi[112:]),
				e.u32(pi[120:]), e.u32(pi[156:]), e.u32(pi[8:]),
				e.u32(pi[12:])) == -1 {
				return -1
			}
			e.flags |= flagsDidCore
			return 1
		}

	case osStyleFreeBSD:
		if typ == ntPrpsinfo && e.flags&flagsIsCore != 0 {
			var argoff uint64
			if e.clazz == elfClass32 {
				argoff = 4 + 4 + 17
			} else {
				argoff = 4 + 4 + 8 + 17
			}
			if doff+argoff+81 <= size {
				if e.printf(", from '%s'", cstrN(nbuf[doff+argoff:], 80)) == -1 {
					return -1
				}
			}
			pidoff := argoff + 81 + 2
			if doff+pidoff+4 <= size {
				if e.printf(", pid=%d", e.u32(nbuf[doff+pidoff:])) == -1 {
					return -1
				}
			}
			e.flags |= flagsDidCore
		}

	default:
		if typ == ntPrpsinfo && e.flags&flagsIsCore != 0 {
			offs := e.prpsoffsets()
		next:
			for i := 0; i < len(offs); i++ {
				reloffset := offs[i]
				noffset := doff + reloffset
				var j uint64
				for j = 0; j < 16; j, noffset, reloffset = j+1, noffset+1, reloffset+1 {
					if noffset >= size {
						continue next
					}
					if reloffset >= uint64(descsz) {
						continue next
					}
					c := nbuf[noffset]
					if c == 0 {
						if j == 0 {
							continue next
						}
						break
					} else if !cIsPrint(c) || isQuote(c) {
						continue next
					}
				}
				for k := i + 1; k < len(offs); k++ {
					adjust := true
					if offs[k] >= offs[i] {
						continue
					}
					if offs[k] == offs[i]-16 && j == 16 {
						continue
					}
					for no := doff + offs[k]; no < doff+offs[i]; no++ {
						adjust = adjust && cIsPrint(nbuf[no])
					}
					if adjust {
						i = k
					}
				}
				start := doff + offs[i]
				cp := start
				for cp < size && nbuf[cp] != 0 && cIsPrint(nbuf[cp]) {
					cp++
				}
				for cp > start && cIsSpace(nbuf[cp-1]) {
					cp--
				}
				if e.printf(", from '%s'", copystr(256, cp-start, nbuf[start:cp])) == -1 {
					return -1
				}
				e.flags |= flagsDidCore
				return 1
			}
		}
	}
	return 0
}

func (e *elfFile) getOffsetFromVirtaddr(off int64, num int, virtaddr uint64) int64 {
	for ; num > 0; num-- {
		ph, ok := e.readPhdr(off)
		if !ok {
			if e.printf(", can't read elf program header at %d", off) == -1 {
				return -1
			}
			return 0
		}
		off += int64(e.phSize())
		if e.fsize != elfSizeUnknown && ph.offset > e.fsize {
			continue
		}
		if virtaddr >= ph.vaddr && virtaddr < ph.vaddr+ph.filesz {
			return ph.offset + int64(virtaddr-ph.vaddr)
		}
	}
	return 0
}

func (e *elfFile) getStringOnVirtaddr(phOff int64, phNum int, virtaddr uint64) []byte {
	var buf [256]byte
	offset := e.getOffsetFromVirtaddr(phOff, phNum, virtaddr)
	n := -1
	if offset >= 0 {
		n = e.pread(buf[:], offset)
	}
	if offset < 0 || n <= 0 {
		e.printf(", can't read elf string at %d", offset)
		return nil
	}
	buf[n-1] = 0
	i := 0
	for buf[i] != 0 && cIsPrint(buf[i]) {
		i++
	}
	if buf[i] != 0 {
		return nil
	}
	return buf[:i]
}

func (e *elfFile) doAuxvNote(nbuf []byte, typ, descsz uint32, doff uint64, phOff int64, phNum int) int {
	if e.flags&(flagsIsCore|flagsDidCoreStyle) != flagsIsCore|flagsDidCoreStyle {
		return 0
	}
	switch e.flags & flagsCoreStyle {
	case osStyleSVR4:
		if typ != ntAuxv {
			return 0
		}
	default:
		return 0
	}
	e.flags |= flagsDidAuxv

	elsize := uint64(16)
	if e.clazz == elfClass32 {
		elsize = 8
	}
	nval := 0
	for off := uint64(0); off+elsize <= uint64(descsz); off += elsize {
		ent := nbuf[doff+off:]
		var atype, aval uint64
		if e.clazz == elfClass32 {
			atype, aval = uint64(e.u32(ent)), uint64(e.u32(ent[4:]))
		} else {
			atype, aval = e.u64(ent), e.u64(ent[8:])
		}
		if nval >= 50 {
			e.errorf("Too many ELF Auxv elements")
			return 1
		}
		nval++
		var tag string
		isString := false
		switch atype {
		case atLinuxExecfn:
			isString, tag = true, "execfn"
		case atLinuxPlatform:
			isString, tag = true, "platform"
		case atLinuxUID:
			tag = "real uid"
		case atLinuxGID:
			tag = "real gid"
		case atLinuxEUID:
			tag = "effective uid"
		case atLinuxEGID:
			tag = "effective gid"
		default:
			continue
		}
		if isString {
			s := e.getStringOnVirtaddr(phOff, phNum, aval)
			if len(s) == 0 {
				continue
			}
			if e.printf(", %s: '%s'", tag, s) == -1 {
				return -1
			}
		} else {
			if e.printf(", %s: %d", tag, int32(aval)) == -1 {
				return -1
			}
		}
	}
	return 1
}

func (e *elfFile) dodynamic(dbuf []byte, offset uint64, pie *bool, need *int) uint64 {
	size := uint64(len(dbuf))
	dsz := uint64(16)
	if e.clazz == elfClass32 {
		dsz = 8
	}
	if dsz+offset > size {
		return dsz + offset
	}
	d := dbuf[offset:]
	offset += dsz
	var tag, val uint64
	if e.clazz == elfClass32 {
		tag, val = uint64(e.u32(d)), uint64(e.u32(d[4:]))
	} else {
		tag, val = e.u64(d), e.u64(d[8:])
	}
	switch tag {
	case dtFlags1:
		if val&df1PIE != 0 {
			*pie = true
			e.ms.mode |= 0111
		} else {
			e.ms.mode &^= 0111
		}
	case dtNeeded:
		*need++
	}
	return offset
}

// donote parses the note at offset in nbuf (whose length is upstream's
// size argument) and returns the offset of the next one, or 0 to stop.
func (e *elfFile) donote(nbuf []byte, offset, align uint64, phOff int64, phNum int) uint64 {
	size := uint64(len(nbuf))
	elfAlign := func(a uint64) uint64 { return ((a + align - 1) / align) * align }

	if e.notecount == 0 {
		return 0
	}
	e.notecount--

	if 12+offset > size {
		return 12 + offset
	}
	h := nbuf[offset:]
	offset += 12
	namesz := e.u32(h[0:])
	descsz := e.u32(h[4:])
	typ := e.u32(h[8:])

	if namesz == 0 && descsz == 0 {
		if offset >= size {
			return offset
		}
		return size
	}
	if namesz&0x80000000 != 0 {
		e.printf(", bad note name size %s", hexAlt(uint64(namesz)))
		return 0
	}
	if descsz&0x80000000 != 0 {
		e.printf(", bad note description size %s", hexAlt(uint64(descsz)))
		return 0
	}

	noff := offset
	doff := elfAlign(offset + uint64(namesz))
	if offset+uint64(namesz) > size {
		return doff
	}
	offset = elfAlign(doff + uint64(descsz))
	if doff+uint64(descsz) > size || doff > size {
		if offset >= size {
			return offset
		}
		return size
	}

	if e.flags&flagsDidOSNote == 0 {
		if e.doOSNote(nbuf, typ, namesz, descsz, noff, doff) != 0 {
			return offset
		}
	}
	if e.flags&flagsDidBuildID == 0 {
		if e.doBidNote(nbuf, typ, namesz, descsz, noff, doff) != 0 {
			return offset
		}
	}
	if e.flags&flagsDidNetBSDPax == 0 {
		if e.doPaxNote(nbuf, typ, namesz, descsz, noff, doff) != 0 {
			return offset
		}
	}
	if e.flags&flagsDidAndroidMemtag == 0 {
		if e.doMemtagNote(nbuf, typ, namesz, descsz, noff, doff) != 0 {
			return offset
		}
	}
	if e.flags&flagsDidCore == 0 {
		if e.doCoreNote(nbuf, typ, namesz, descsz, noff, doff) != 0 {
			return offset
		}
	}
	if e.flags&flagsDidAuxv == 0 {
		if e.doAuxvNote(nbuf, typ, descsz, doff, phOff, phNum) != 0 {
			return offset
		}
	}

	if nameEquals(nbuf, noff, namesz, "NetBSD") {
		if descsz > 100 {
			descsz = 100
		}
		var flag int
		var tag string
		switch typ {
		case ntNetBSDVersion:
			return offset
		case ntNetBSDMarch:
			flag, tag = flagsDidNetBSDMarch, "compiled for"
		case ntNetBSDCmodel:
			flag, tag = flagsDidNetBSDCmodel, "compiler model"
		case ntNetBSDEmulation:
			flag, tag = flagsDidNetBSDEmulation, "emulation:"
		default:
			if e.flags&flagsDidNetBSDUnknown != 0 {
				return offset
			}
			e.flags |= flagsDidNetBSDUnknown
			e.printf(", note=%d", typ)
			return offset
		}
		if e.flags&flag != 0 {
			return offset
		}
		e.flags |= flag
		e.printf(", %s: %s", tag,
			copystr(256, uint64(descsz), nbuf[doff:doff+uint64(descsz)]))
		return offset
	}
	return offset
}

func (e *elfFile) doshn(off int64, num int, size uint64, mach uint16, strtab int) int {
	if e.ms.flags&Mime != 0 {
		return 0
	}
	if num == 0 {
		if e.printf(", no section header") == -1 {
			return -1
		}
		return 0
	}
	if size != uint64(e.shSize()) {
		if e.printf(", corrupted section header size") == -1 {
			return -1
		}
		return 0
	}

	stripped, hasDebugInfo := true, false
	nbadcap := 0
	var capHW1, capSF1 uint64

	offs := off + int64(size*uint64(int64(strtab)))
	sh, ok := e.readShdr(offs)
	if !ok {
		if e.printf(", missing section headers at %d", offs) == -1 {
			return -1
		}
		return 0
	}
	nameOff := sh.offset
	if e.fsize != elfSizeUnknown && e.fsize < nameOff {
		if e.printf(", too large section header offset %d", nameOff) == -1 {
			return -1
		}
		return 0
	}

	for ; num > 0; num-- {
		// Upstream reads the name using the previously read section
		// header (the string table's header on the first iteration).
		offs = nameOff + int64(sh.name)
		var name [50]byte
		n := e.pread(name[:len(name)-1], offs)
		if n == -1 {
			if e.printf(", can't read name of elf section at %d", offs) == -1 {
				return -1
			}
			return 0
		}
		if string(cstr(name[:n])) == ".debug_info" {
			hasDebugInfo = true
			stripped = false
		}

		sh, ok = e.readShdr(off)
		if !ok {
			if e.printf(", can't read elf section at %d", off) == -1 {
				return -1
			}
			return 0
		}
		off += int64(size)

		switch sh.typ {
		case shtSymtab:
			stripped = false
		default:
			if e.fsize != elfSizeUnknown && sh.offset > e.fsize {
				continue
			}
		}

		switch sh.typ {
		case shtNote:
			if sh.size+uint64(sh.offset) > uint64(e.fsize) {
				if e.printf(", note offset/size %s+%s exceeds file size %s",
					hexAlt(uint64(sh.offset)), hexAlt(sh.size),
					hexAlt(uint64(e.fsize))) == -1 {
					return -1
				}
				return 0
			}
			if sh.size > elfShsizeMax {
				e.errorf("Note section size too big (%d > %d)", sh.size, elfShsizeMax)
				return -1
			}
			if r := e.readNoteSection(sh); r != 1 {
				return r
			}
		case shtSunwCap:
			switch mach {
			case emSparc, emSparcV9, emIA64, em386, emAMD64:
			default:
				continue
			}
			if nbadcap > 5 {
				continue
			}
			if sh.offset < 0 {
				e.errorf("error seeking (Invalid argument)")
				return -1
			}
			e.seekPos = sh.offset
			csz := uint64(16)
			if e.clazz == elfClass32 {
				csz = 8
			}
			var coff int64
		capLoop:
			for {
				// Upstream compares as off_t (signed).
				coff += int64(csz)
				if coff > int64(sh.size) {
					break
				}
				var cbuf [16]byte
				if e.pread(cbuf[:csz], e.seekPos) != int(csz) {
					e.errorf("error reading")
					return -1
				}
				e.seekPos += int64(csz)
				if cbuf[0] == 'A' {
					break
				}
				var tag, val uint64
				if e.clazz == elfClass32 {
					tag, val = uint64(e.u32(cbuf[:])), uint64(e.u32(cbuf[4:]))
				} else {
					tag, val = e.u64(cbuf[:]), e.u64(cbuf[8:])
				}
				switch tag {
				case caSunwNull:
				case caSunwHW1:
					capHW1 |= val
				case caSunwSF1:
					capSF1 |= val
				default:
					if e.printf(", with unknown capability %s = %s",
						hexAlt(tag), hexAlt(val)) == -1 {
						return -1
					}
					nbadcap++
					if nbadcap-1 > 2 {
						break capLoop
					}
				}
			}
		}
	}

	if hasDebugInfo {
		if e.printf(", with debug_info") == -1 {
			return -1
		}
	}
	s := ""
	if !stripped {
		s = "not "
	}
	if e.printf(", %sstripped", s) == -1 {
		return -1
	}
	if capHW1 != 0 {
		var cdp []capDesc
		switch mach {
		case emSparc, emSparc32Plus, emSparcV9:
			cdp = capDescSparc
		case em386, emIA64, emAMD64:
			cdp = capDesc386
		}
		if e.printf(", uses") == -1 {
			return -1
		}
		if cdp != nil {
			for _, cd := range cdp {
				if capHW1&cd.mask != 0 {
					if e.printf(" %s", cd.name) == -1 {
						return -1
					}
					capHW1 &^= cd.mask
				}
			}
			if capHW1 != 0 {
				if e.printf(" unknown hardware capability %s", hexAlt(capHW1)) == -1 {
					return -1
				}
			}
		} else {
			if e.printf(" hardware capability %s", hexAlt(capHW1)) == -1 {
				return -1
			}
		}
	}
	if capSF1 != 0 {
		if capSF1&sf1FPUsed != 0 {
			msg := ", not known to use frame pointer"
			if capSF1&sf1FPKnown != 0 {
				msg = ", uses frame pointer"
			}
			if e.printf("%s", msg) == -1 {
				return -1
			}
		}
		capSF1 &^= sf1SunwMask
		if capSF1 != 0 {
			if e.printf(", with unknown software capability %s", hexAlt(capSF1)) == -1 {
				return -1
			}
		}
	}
	return 0
}

// readNoteSection reads and parses an SHT_NOTE section. It returns 1 to
// continue with the next section, or the value doshn should return.
func (e *elfFile) readNoteSection(sh elfShdr) int {
	readErr := func() int {
		if e.printf(", can't read elf note at %d", sh.offset) == -1 {
			return -1
		}
		return 0
	}
	if sh.offset < 0 {
		return readErr()
	}
	// The size check above bounds the section by the file size, so
	// when no more notes may be parsed the read (which would succeed)
	// can be skipped without changing the outcome.
	if e.notecount == 0 && e.fsize != elfSizeUnknown && !e.fbufOnly {
		return 1
	}
	// Do not allocate more than can actually be read.
	if e.fbufOnly && sh.size > uint64(len(e.b.fbuf)) {
		return readErr()
	}
	if e.fsize != elfSizeUnknown && sh.size > uint64(e.fsize) {
		return readErr()
	}
	nbuf := make([]byte, sh.size)
	if e.pread(nbuf, sh.offset) < len(nbuf) {
		return readErr()
	}
	var noff uint64
	for {
		if noff >= sh.size {
			break
		}
		noff = e.donote(nbuf, noff, 4, 0, 0)
		if noff == 0 {
			break
		}
	}
	return 1
}

func (e *elfFile) dophnExec(off int64, num int, size uint64, shNum int) int {
	if num == 0 {
		if e.printf(", no program header") == -1 {
			return -1
		}
		return 0
	}
	if size != uint64(e.phSize()) {
		if e.printf(", corrupted program header size") == -1 {
			return -1
		}
		return 0
	}
	mime := e.ms.flags&Mime != 0
	var nbuf [elfNBufSize]byte
	var interp []byte
	pie, dynamic := false, false
	need := 0

	for ; num > 0; num-- {
		ph, ok := e.readPhdr(off)
		if !ok {
			if e.printf(", can't read elf program headers at %d", off) == -1 {
				return -1
			}
			return 0
		}
		off += int64(size)
		bufsize := 0
		align := uint64(4)
		doread := false

		switch ph.typ {
		case ptDynamic:
			doread = true
		case ptNote:
			if shNum != 0 {
				continue
			}
			align = ph.align
			if align&0x80000000 != 0 || align < 4 {
				if e.printf(", invalid note alignment %s", hexAlt(align)) == -1 {
					return -1
				}
				align = 4
			}
			doread = true
		case ptInterp:
			doread = true
		default:
			if e.fsize != elfSizeUnknown && ph.offset > e.fsize {
				continue
			}
		}

		if doread {
			l := uint64(len(nbuf))
			if ph.filesz < l {
				l = ph.filesz
			}
			bufsize = e.pread(nbuf[:l], ph.offset)
			if bufsize == -1 {
				if e.printf(", can't read section at %d", ph.offset) == -1 {
					return -1
				}
				return 0
			}
		}

		switch ph.typ {
		case ptDynamic:
			dynamic = true
			e.ms.mode &^= 0111
			var offset uint64
			for {
				if offset >= uint64(bufsize) {
					break
				}
				offset = e.dodynamic(nbuf[:bufsize], offset, &pie, &need)
				if offset == 0 {
					break
				}
			}
		case ptInterp:
			need++
			if mime {
				continue
			}
			if bufsize != 0 && nbuf[0] != 0 {
				nbuf[bufsize-1] = 0
				interp = append(interp[:0], cstr(nbuf[:bufsize])...)
			} else {
				interp = append(interp[:0], "*empty*"...)
			}
		case ptNote:
			if mime {
				return 0
			}
			var offset uint64
			for {
				if offset >= uint64(bufsize) {
					break
				}
				offset = e.donote(nbuf[:bufsize], offset, align, 0, 0)
				if offset == 0 {
					break
				}
			}
		}
	}
	if mime {
		return 0
	}
	str := "statically"
	if dynamic {
		if pie && need == 0 {
			str = "static-pie"
		} else {
			str = "dynamically"
		}
	}
	if e.printf(", %s linked", str) == -1 {
		return -1
	}
	if len(interp) > 0 {
		if e.printf(", interpreter %s", elfPrintable(interp, elfNBufSize, e.ms.flags&Raw != 0)) == -1 {
			return -1
		}
	}
	return 0
}

// tryELF is file_tryelf(): it prints information about ELF files that
// cannot easily be expressed as magic rules.
func (ms *matchState) tryELF(b *buffer) int {
	if ms.flags&(Apple|Extension) != 0 {
		return 0
	}
	buf := b.fbuf
	if len(buf) < 6 || buf[0] != 0x7f || (buf[1] != 'E' && buf[1] != 'O') ||
		buf[2] != 'L' || buf[3] != 'F' {
		return 0
	}

	e := &elfFile{ms: ms, b: b, notecount: elfNotesMax}
	if b.readAt == nil || !b.regular {
		// Upstream copies unseekable input to a temporary file; the
		// data we have is what was read.
		e.fbufOnly = true
		e.fsize = int64(len(buf))
	} else {
		e.fsize = b.size
	}

	e.clazz = int(buf[4])
	if buf[5] == 1 {
		e.bo = binary.LittleEndian
	} else {
		e.bo = binary.BigEndian
	}

	var (
		typ, phnum, shnum, phentsize, shentsize, machine, shstrndx uint16
		phoff, shoff                                               int64
	)
	switch e.clazz {
	case elfClass32:
		if len(buf) <= 52 {
			return 0
		}
		typ = e.u16(buf[16:])
		machine = e.u16(buf[18:])
		phoff = int64(e.u32(buf[28:]))
		shoff = int64(e.u32(buf[32:]))
		phentsize = e.u16(buf[42:])
		phnum = e.u16(buf[44:])
		shentsize = e.u16(buf[46:])
		shnum = e.u16(buf[48:])
		shstrndx = e.u16(buf[50:])
	case elfClass64:
		if len(buf) <= 64 {
			return 0
		}
		typ = e.u16(buf[16:])
		machine = e.u16(buf[18:])
		phoff = int64(e.u64(buf[32:]))
		shoff = int64(e.u64(buf[40:]))
		phentsize = e.u16(buf[54:])
		phnum = e.u16(buf[56:])
		shentsize = e.u16(buf[58:])
		shnum = e.u16(buf[60:])
		shstrndx = e.u16(buf[62:])
	default:
		if e.printf(", unknown class %d", e.clazz) == -1 {
			return -1
		}
		return 0
	}

	switch typ {
	case etCore:
		if phnum > elfPhnumMax {
			return e.toomany("program headers", int(phnum))
		}
		e.flags |= flagsIsCore
		if e.dophnCore(phoff, int(phnum), uint64(phentsize)) == -1 {
			return -1
		}
	case etExec, etDyn, etRel:
		if typ != etRel {
			if phnum > elfPhnumMax {
				return e.toomany("program", int(phnum))
			}
			if shnum > elfShnumMax {
				return e.toomany("section", int(shnum))
			}
			if e.dophnExec(phoff, int(phnum), uint64(phentsize), int(shnum)) == -1 {
				return -1
			}
		}
		if shnum > elfShnumMax {
			return e.toomany("section headers", int(shnum))
		}
		if e.doshn(shoff, int(shnum), uint64(shentsize), machine, int(shstrndx)) == -1 {
			return -1
		}
	}
	if e.notecount == 0 {
		return e.toomany("notes", elfNotesMax)
	}
	return 1
}
