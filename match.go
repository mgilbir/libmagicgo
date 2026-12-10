// Behaviour follows softmagic.c from file(1), Copyright (c) Ian F. Darwin and
// Christos Zoulas, distributed under the BSD license in magic/COPYING.

package magic

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
)

// buffer is the data being identified.
type buffer struct {
	fbuf []byte
	// When the data comes from a file larger than what we read, ebuf
	// holds its tail (for offsets relative to the end of file).
	hasFile bool
	regular bool
	size    int64
	readAt  func(p []byte, off int64) (int, error)
	ebuf    []byte
	elen    int // -1: bad
	filled  bool
	mode    uint32
	// truncated is set when fbuf is known not to hold all of the data:
	// the source had more than the bytes limit.
	truncated bool
}

const badSize = -1

func (b *buffer) fill() bool {
	if b.filled {
		return b.elen != badSize
	}
	b.filled = true
	if !b.hasFile {
		return true
	}
	if !b.regular {
		b.elen = badSize
		return false
	}
	elen := int64(len(b.fbuf))
	if b.size < elen {
		elen = b.size
	}
	if elen == 0 {
		b.elen = 0
		return true
	}
	if b.size == int64(len(b.fbuf)) || b.readAt == nil {
		b.ebuf = b.fbuf[len(b.fbuf)-int(elen):]
		b.elen = int(elen)
		return true
	}
	e := make([]byte, elen)
	n, err := b.readAt(e, b.size-elen)
	if int64(n) != elen && err != nil {
		b.elen = badSize
		return false
	}
	b.ebuf = e
	b.elen = int(elen)
	return true
}

type levelInfo struct {
	off       int32
	gotMatch  bool
	lastMatch bool
}

// matchState is the per-lookup state (the upstream struct magic_set minus
// the database).
type matchState struct {
	m     *Magic
	flags Flags

	out    []byte
	err    error
	outErr bool

	offset  uint32
	eoffset uint32

	search struct {
		s     []byte // nil when unset
		sLen  int
		off   int
		rmLen int
	}
	val [128]byte

	li []levelInfo

	mode uint32

	// done is closed when the lookup is cancelled (nil if it cannot be).
	ctx   context.Context
	done  <-chan struct{}
	ticks uint
}

// cancelled reports whether the lookup has been cancelled, and records the
// reason as the error of the lookup the first time it has.
func (ms *matchState) cancelled() bool {
	if ms.done == nil {
		return false
	}
	select {
	case <-ms.done:
		ms.setErr(context.Cause(ms.ctx))
		return true
	default:
		return false
	}
}

// tick is called from loops whose length depends on the input or on the
// size of the database. It checks for cancellation once in a while.
func (ms *matchState) tick() bool {
	ms.ticks++
	return ms.ticks&0x3f == 0 && ms.cancelled()
}

var errHad = errors.New("magic: error")

func (ms *matchState) printf(s string) {
	if ms.outErr {
		return
	}
	if len(s) > 1024 || len(ms.out)+len(s) > 1024*1024 {
		ms.out = ms.out[:0]
		ms.setErr(fmt.Errorf("output buffer space exceeded"))
		return
	}
	// The output is a C string built one piece at a time, so a NUL ends
	// the piece it is in and the pieces after it still follow. The limits
	// above apply to the piece as formatted, as they do in file_vprintf().
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	ms.out = append(ms.out, s...)
}

func (ms *matchState) setErr(err error) {
	if ms.err == nil {
		ms.err = err
	}
	ms.outErr = true
}

const fileSeparator = "\n- "

func (ms *matchState) separator() { ms.printf(fileSeparator) }

func (ms *matchState) trimSeparator() {
	if bytes.HasSuffix(ms.out, []byte(fileSeparator)) && len(ms.out) > len(fileSeparator) {
		ms.out = ms.out[:len(ms.out)-len(fileSeparator)]
	}
}

func (ms *matchState) checkMem(level uint32) {
	for uint32(len(ms.li)) <= level {
		ms.li = append(ms.li, levelInfo{})
	}
	ms.li[level] = levelInfo{off: ms.li[level].off}
}

// Little-endian views of the value union.
func (ms *matchState) vB() uint8   { return ms.val[0] }
func (ms *matchState) vH() uint16  { return binary.LittleEndian.Uint16(ms.val[:]) }
func (ms *matchState) vL() uint32  { return binary.LittleEndian.Uint32(ms.val[:]) }
func (ms *matchState) vQ() uint64  { return binary.LittleEndian.Uint64(ms.val[:]) }
func (ms *matchState) vF() float32 { return math.Float32frombits(ms.vL()) }
func (ms *matchState) vD() float64 { return math.Float64frombits(ms.vQ()) }
func (ms *matchState) setH(v uint16) {
	binary.LittleEndian.PutUint16(ms.val[:], v)
}
func (ms *matchState) setL(v uint32) {
	binary.LittleEndian.PutUint32(ms.val[:], v)
}
func (ms *matchState) setQ(v uint64) {
	binary.LittleEndian.PutUint64(ms.val[:], v)
}

// vS returns the value union as a C string.
func (ms *matchState) vS() []byte { return cstr(ms.val[:]) }

// softmagic runs all databases against the buffer.
func (ms *matchState) softmagic(b *buffer, mode uint16, text bool) int {
	var printed, needSep bool
	firstline := true
	indir, name := 0, 0
	rv := 0
	for _, db := range ms.m.dbs {
		ret := ms.match(db.entries, b, 0, mode, text, false, &indir, &name,
			&printed, &needSep, &firstline, nil, nil)
		switch {
		case ret < 0:
			return ret
		case ret == 0:
			continue
		default:
			if ms.flags&Continue == 0 {
				return ret
			}
			rv = ret
		}
	}
	return rv
}

func (ms *matchState) match(magic []*entry, b *buffer, offset int, mode uint16,
	text, flip bool, indirCount, nameCount *int, printedSomething,
	needSeparator, firstline *bool, returnval *int, foundMatch *bool) int {

	var returnvalv int
	var foundMatchv bool
	if returnval == nil {
		returnval = &returnvalv
	}
	if foundMatch == nil {
		foundMatch = &foundMatchv
	}
	print := ms.flags&noDesc == 0
	var contLevel uint32
	ms.checkMem(contLevel)
	bb := &buffer{}

	nmagic := len(magic)
	for magindex := 0; magindex < nmagic; magindex++ {
		if ms.tick() {
			return -1
		}
		m := magic[magindex]
		flush := false

		skip := false
		if m.typ != typeName {
			if isStringType(m.typ) {
				f := m.strFlags() & (strBinTest | strTextTest)
				if (text && f == strBinTest) || (!text && f == strTextTest) {
					skip = true
				}
			}
			if m.flag&mode != mode {
				skip = true
			}
		}
		if skip {
			goto flushLabel
		}

		if !ms.setOffset(m, bb, b, offset, contLevel) {
			if b.elen == badSize {
				continue
			}
			goto flushLabel
		}

		switch r := ms.mget(m, b, bb, offset, contLevel, mode, text, flip,
			indirCount, nameCount, printedSomething, needSeparator, firstline,
			returnval, foundMatch); {
		case r < 0:
			return -1
		case r == 0:
			flush = m.reln != '!'
		default:
			if m.typ == typeIndirect {
				*foundMatch = true
				*returnval = 1
			}
			switch c := ms.magiccheck(m); {
			case c < 0:
				return -1
			case c == 0:
				flush = true
			default:
				flush = false
			}
		}
		if flush {
			goto flushLabel
		}

		if e := ms.handleAnnotation(m, *firstline); e != 0 {
			*foundMatch = true
			*needSeparator = true
			*printedSomething = true
			*returnval = 1
			*firstline = false
			return e
		}

		if m.desc != "" {
			*foundMatch = true
			if print {
				*returnval = 1
				*needSeparator = true
				*printedSomething = true
				ms.printSep(*firstline)
				if ms.mprint(m) < 0 {
					return -1
				}
			}
		}

		if r := ms.moffset(m, len(bb.fbuf), offset, &ms.li[contLevel].off); r <= 0 {
			goto flushLabel
		}

		contLevel++
		ms.checkMem(contLevel)

		for magindex+1 < nmagic && magic[magindex+1].contLevel != 0 {
			magindex++
			m = magic[magindex]

			if contLevel < uint32(m.contLevel) {
				continue
			}
			if contLevel > uint32(m.contLevel) {
				contLevel = uint32(m.contLevel)
			}
			if !ms.setOffset(m, bb, b, offset, contLevel) {
				if b.elen == badSize {
					continue
				}
				goto flushLabel
			}
			if m.flag&flagOffAdd != 0 {
				if contLevel == 0 {
					return 0
				}
				ms.offset += uint32(ms.li[contLevel-1].off)
			}
			if m.cond == condElse || m.cond == condElif {
				if ms.li[contLevel].lastMatch {
					continue
				}
			}
			cflush := false
			switch r := ms.mget(m, b, bb, offset, contLevel, mode, text, flip,
				indirCount, nameCount, printedSomething, needSeparator,
				firstline, returnval, foundMatch); {
			case r < 0:
				return -1
			case r == 0:
				if m.reln != '!' {
					continue
				}
				cflush = true
			default:
				if m.typ == typeIndirect {
					*foundMatch = true
					*returnval = 1
				}
			}
			c := 1
			if !cflush {
				c = ms.magiccheck(m)
			}
			switch {
			case c < 0:
				return -1
			case c == 0:
				ms.li[contLevel].lastMatch = false
			default:
				ms.li[contLevel].lastMatch = true
				if m.typ == typeClear {
					ms.li[contLevel].gotMatch = false
				} else if ms.li[contLevel].gotMatch {
					if m.typ == typeDefault {
						break
					}
				} else {
					ms.li[contLevel].gotMatch = true
				}

				if e := ms.handleAnnotation(m, *firstline); e != 0 {
					*foundMatch = true
					*needSeparator = true
					*printedSomething = true
					*returnval = 1
					*firstline = false
					return e
				}
				if m.desc != "" {
					*foundMatch = true
				}
				if print && m.desc != "" {
					*returnval = 1
					if !*printedSomething {
						*printedSomething = true
						ms.printSep(*firstline)
					}
					if *needSeparator && m.flag&flagNoSpace == 0 {
						ms.printf(" ")
					}
					if ms.mprint(m) < 0 {
						return -1
					}
					*needSeparator = true
				}
				if r := ms.moffset(m, len(bb.fbuf), offset, &ms.li[contLevel].off); r <= 0 {
					contLevel--
				}
				contLevel++
				ms.checkMem(contLevel)
			}
		}
		if *printedSomething {
			*firstline = false
		}
		if *foundMatch {
			if ms.flags&Continue == 0 {
				return *returnval
			}
			*printedSomething = false
			*firstline = false
		}
		contLevel = 0
		continue

	flushLabel:
		for magindex < nmagic-1 && magic[magindex+1].contLevel != 0 {
			magindex++
		}
		contLevel = 0
	}
	return *returnval
}

func (ms *matchState) printSep(firstline bool) {
	if firstline {
		return
	}
	ms.separator()
}

func (ms *matchState) handleAnnotation(m *entry, firstline bool) int {
	if ms.flags&Apple != 0 && m.apple != "" {
		if !firstline && ms.flags&Continue == 0 {
			return 1
		}
		ms.printSep(firstline)
		a := m.apple
		if len(a) > 8 {
			a = a[:8]
		}
		ms.printf(a)
		return 1
	}
	if ms.flags&Extension != 0 && m.ext != "" {
		if !firstline && ms.flags&Continue == 0 {
			return 1
		}
		ms.printSep(firstline)
		ms.printf(m.ext)
		return 1
	}
	if ms.flags&MimeType != 0 && m.mime != "" {
		if !firstline && ms.flags&Continue == 0 {
			return 1
		}
		ms.printSep(firstline)
		p, ok := ms.varexpand(m.mime)
		if !ok {
			p = m.mime
		}
		ms.printf(p)
		return 1
	}
	return 0
}

// varexpand expands ${x?yes:no} constructs.
func (ms *matchState) varexpand(str string) (string, bool) {
	var b strings.Builder
	for {
		i := strings.Index(str, "${")
		if i < 0 {
			break
		}
		b.WriteString(str[:i])
		p := str[i+2:]
		if len(p) < 2 || p[1] != '?' {
			return "", false
		}
		rest := p[2:]
		colon := strings.IndexByte(rest, ':')
		if colon < 0 {
			return "", false
		}
		t := rest[:colon]
		rest = rest[colon+1:]
		brace := strings.IndexByte(rest, '}')
		if brace < 0 {
			return "", false
		}
		e := rest[:brace]
		switch p[0] {
		case 'x':
			if ms.mode&0111 != 0 {
				b.WriteString(t)
			} else {
				b.WriteString(e)
			}
		default:
			return "", false
		}
		str = rest[brace+1:]
	}
	b.WriteString(str)
	if b.Len() >= 512 {
		return "", false
	}
	return b.String(), true
}

var fmtStrRe = func() func(string) bool {
	// Matches "%[-0-9\.]*s" anywhere in the string.
	return func(s string) bool {
		for i := 0; i < len(s); i++ {
			if s[i] != '%' {
				continue
			}
			j := i + 1
			for j < len(s) && (s[j] == '-' || s[j] == '.' || cIsDigit(s[j])) {
				j++
			}
			if j < len(s) && s[j] == 's' {
				return true
			}
		}
		return false
	}
}()

func (ms *matchState) mprint(m *entry) int {
	desc, ok := ms.varexpand(m.desc)
	if !ok {
		desc = m.desc
	}
	raw := ms.flags&Raw != 0
	printer := func(v uint64, signed, quad bool, bits int) {
		v = signExtend(m, v)
		unsigned := m.flag&flagUnsigned != 0
		var sv int64
		switch bits {
		case 8:
			if unsigned {
				sv = int64(uint8(v))
			} else {
				sv = int64(int8(v))
			}
		case 16:
			if unsigned {
				sv = int64(uint16(v))
			} else {
				sv = int64(int16(v))
			}
		case 32:
			if unsigned {
				sv = int64(uint32(v))
			} else {
				sv = int64(int32(v))
			}
		default:
			sv = int64(v)
		}
		if fmtStrRe(desc) {
			var s string
			if unsigned {
				if bits == 64 {
					s = fmt.Sprintf("%d", uint64(sv))
				} else {
					s = fmt.Sprintf("%d", sv)
				}
			} else {
				s = fmt.Sprintf("%d", sv)
			}
			ms.printf(cSprintf(desc, strArg(s)))
			return
		}
		if quad {
			ms.printf(cSprintf(desc, longlongArg(sv)))
		} else {
			ms.printf(cSprintf(desc, intArg(sv)))
		}
	}
	switch m.typ {
	case typeByte:
		printer(uint64(ms.vB()), true, false, 8)
	case typeShort, typeBeshort, typeLeshort:
		printer(uint64(ms.vH()), true, false, 16)
	case typeLong, typeBelong, typeLelong, typeMelong:
		printer(uint64(ms.vL()), true, false, 32)
	case typeQuad, typeBequad, typeLequad, typeOffset:
		printer(ms.vQ(), true, true, 64)
	case typeString, typePstring, typeBestring16, typeLestring16:
		if m.reln == '=' || m.reln == '!' {
			ms.printf(cSprintf(desc, strArg(printable(m.str, raw))))
		} else {
			str := ms.val[:]
			if len(cstr(m.str)) == 0 {
				if i := bytes.IndexAny(cstr(str), "\r\n"); i >= 0 {
					str[i] = 0
				}
			}
			s := cstr(str)
			if m.strFlags()&strTrim != 0 {
				s = strtrim(s)
			}
			ms.printf(cSprintf(desc, strArg(printable(s, raw))))
		}
	case typeDate, typeBedate, typeLedate, typeMedate:
		ms.printf(cSprintf(desc, strArg(fmtDatetime(uint64(ms.vL()), 0, ms.m.loc))))
	case typeLdate, typeBeldate, typeLeldate, typeMeldate:
		ms.printf(cSprintf(desc, strArg(fmtDatetime(uint64(ms.vL()), timeLocal, ms.m.loc))))
	case typeQdate, typeBeqdate, typeLeqdate:
		ms.printf(cSprintf(desc, strArg(fmtDatetime(ms.vQ(), 0, ms.m.loc))))
	case typeQldate, typeBeqldate, typeLeqldate:
		ms.printf(cSprintf(desc, strArg(fmtDatetime(ms.vQ(), timeLocal, ms.m.loc))))
	case typeQwdate, typeBeqwdate, typeLeqwdate:
		ms.printf(cSprintf(desc, strArg(fmtDatetime(ms.vQ(), timeWindows, ms.m.loc))))
	case typeFloat, typeBefloat, typeLefloat:
		vf := float64(ms.vF())
		if fmtStrRe(desc) {
			ms.printf(cSprintf(desc, strArg(cSprintf("%g", doubleArg(vf)))))
		} else {
			ms.printf(cSprintf(desc, doubleArg(vf)))
		}
	case typeDouble, typeBedouble, typeLedouble:
		vd := ms.vD()
		if fmtStrRe(desc) {
			ms.printf(cSprintf(desc, strArg(cSprintf("%g", doubleArg(vd)))))
		} else {
			ms.printf(cSprintf(desc, doubleArg(vd)))
		}
	case typeSearch, typeRegex:
		if ms.search.s == nil {
			break
		}
		n := ms.search.rmLen
		if n > len(ms.search.s) {
			n = len(ms.search.s)
		}
		cp := cstr(ms.search.s[:n])
		if m.strFlags()&strTrim != 0 {
			cp = strtrim(cp)
		}
		ms.printf(cSprintf(desc, strArg(printable(cp, raw))))
	case typeDefault, typeClear:
		ms.printf(m.desc)
	case typeIndirect, typeUse, typeName:
	case typeDer:
		ms.printf(cSprintf(desc, strArg(printable(ms.vS(), raw))))
	case typeGUID, typeLeGUID:
		ms.printf(cSprintf(desc, strArg(printGUID(ms.val[:16], false))))
	case typeBeGUID:
		ms.printf(cSprintf(desc, strArg(printGUID(ms.val[:16], true))))
	case typeMsdosdate, typeBemsdosdate, typeLemsdosdate:
		ms.printf(cSprintf(desc, strArg(fmtDate(ms.vH()))))
	case typeMsdostime, typeBemsdostime, typeLemsdostime:
		ms.printf(cSprintf(desc, strArg(fmtTime(ms.vH()))))
	case typeOctal:
		ms.printf(cSprintf(desc, strArg(fmtNumber(m.str, 8))))
	default:
		ms.setErr(fmt.Errorf("invalid m->type (%d) in mprint()", m.typ))
		return -1
	}
	return 0
}

func (ms *matchState) moffset(m *entry, nbytes int, offset int, op *int32) int {
	var o int32
	switch m.typ {
	case typeByte:
		o = int32(ms.offset + 1)
	case typeShort, typeBeshort, typeLeshort, typeMsdosdate, typeLemsdosdate,
		typeBemsdosdate, typeMsdostime, typeLemsdostime, typeBemsdostime:
		o = int32(ms.offset + 2)
	case typeLong, typeBelong, typeLelong, typeMelong:
		o = int32(ms.offset + 4)
	case typeQuad, typeBequad, typeLequad:
		o = int32(ms.offset + 8)
	case typeString, typePstring, typeBestring16, typeLestring16, typeOctal:
		if m.reln == '=' || m.reln == '!' {
			o = int32(ms.offset + uint32(m.vallen))
		} else {
			if len(cstr(m.str)) == 0 {
				s := ms.val[:]
				if i := bytes.IndexAny(cstr(s), "\r\n"); i >= 0 {
					s[i] = 0
				}
			}
			o = int32(ms.offset + uint32(len(ms.vS())))
			if m.typ == typePstring {
				l := pstringLengthSize(m)
				if l < 0 {
					return -1
				}
				o += int32(l)
			}
		}
	case typeDate, typeBedate, typeLedate, typeMedate, typeLdate, typeBeldate,
		typeLeldate, typeMeldate:
		o = int32(ms.offset + 4)
	case typeQdate, typeBeqdate, typeLeqdate, typeQldate, typeBeqldate, typeLeqldate:
		o = int32(ms.offset + 8)
	case typeFloat, typeBefloat, typeLefloat:
		o = int32(ms.offset + 4)
	case typeDouble, typeBedouble, typeLedouble:
		o = int32(ms.offset + 8)
	case typeRegex:
		vlen := 0
		if m.strFlags()&regexOffsetStart == 0 {
			vlen = ms.search.rmLen
		}
		o = int32(ms.search.off + vlen - offset)
	case typeSearch:
		vlen := 0
		if m.strFlags()&regexOffsetStart == 0 {
			vlen = int(m.vallen)
		}
		o = int32(ms.search.off + vlen - offset)
	case typeClear, typeDefault, typeIndirect, typeOffset, typeUse:
		o = int32(ms.offset)
	case typeDer:
		o = int32(ms.derOffs(m, nbytes))
		if o == -1 || int(uint32(o)) > nbytes {
			*op = 0
			return 0
		}
	case typeBeGUID, typeLeGUID, typeGUID:
		o = int32(ms.offset + 16)
	default:
		o = 0
	}
	if uint64(uint32(o)) > uint64(nbytes) || o < 0 && uint64(uint32(o)) > uint64(nbytes) {
		return -1
	}
	*op = o
	return 1
}

func cvtFlip(t uint8, flip bool) uint8 {
	if !flip {
		return t
	}
	switch t {
	case typeBeshort:
		return typeLeshort
	case typeBelong:
		return typeLelong
	case typeBedate:
		return typeLedate
	case typeBeldate:
		return typeLeldate
	case typeBequad:
		return typeLequad
	case typeBeqdate:
		return typeLeqdate
	case typeBeqldate:
		return typeLeqldate
	case typeBeqwdate:
		return typeLeqwdate
	case typeLeshort:
		return typeBeshort
	case typeLelong:
		return typeBelong
	case typeLedate:
		return typeBedate
	case typeLeldate:
		return typeBeldate
	case typeLequad:
		return typeBequad
	case typeLeqdate:
		return typeBeqdate
	case typeLeqldate:
		return typeBeqldate
	case typeLeqwdate:
		return typeBeqwdate
	case typeBefloat:
		return typeLefloat
	case typeLefloat:
		return typeBefloat
	case typeBedouble:
		return typeLedouble
	case typeLedouble:
		return typeBedouble
	case typeBemsdosdate:
		return typeLemsdosdate
	case typeLemsdosdate:
		return typeBemsdosdate
	case typeBemsdostime:
		return typeLemsdostime
	case typeLemsdostime:
		return typeBemsdostime
	}
	return t
}

// applyOp applies the mask operation of m to v, which has the given width.
func applyOp(m *entry, v uint64, bits int) (uint64, bool) {
	mask := m.numMask()
	signed := m.flag&flagUnsigned == 0
	trunc := func(x uint64) uint64 {
		if bits == 64 {
			return x
		}
		return x & (1<<uint(bits) - 1)
	}
	sext := func(x uint64) int64 {
		switch bits {
		case 8:
			return int64(int8(x))
		case 16:
			return int64(int16(x))
		case 32:
			return int64(int32(x))
		}
		return int64(x)
	}
	if mask != 0 {
		mk := trunc(mask)
		switch m.maskOp & opMask {
		case opAnd:
			v &= mk
		case opOr:
			v |= mk
		case opXor:
			v ^= mk
		case opAdd:
			v += mk
		case opMinus:
			v -= mk
		case opMultiply:
			v *= mk
		case opDivide, opModulo:
			if mk == 0 {
				return 0, false
			}
			if signed {
				a, d := sext(v), sext(mk)
				if bits >= 32 && d == -1 && a == sext(uint64(1)<<uint(bits-1)) {
					return 0, false
				}
				if m.maskOp&opMask == opDivide {
					v = uint64(a / d)
				} else {
					v = uint64(a % d)
				}
			} else {
				if m.maskOp&opMask == opDivide {
					v = trunc(v) / mk
				} else {
					v = trunc(v) % mk
				}
			}
		}
	}
	if m.maskOp&opInverse != 0 {
		v = ^v
	}
	return trunc(v), true
}

func (ms *matchState) cvt8(m *entry) bool {
	v, ok := applyOp(m, uint64(ms.val[0]), 8)
	ms.val[0] = byte(v)
	return ok
}

func (ms *matchState) cvt16(m *entry) bool {
	v, ok := applyOp(m, uint64(ms.vH()), 16)
	ms.setH(uint16(v))
	return ok
}

func (ms *matchState) cvt32(m *entry) bool {
	v, ok := applyOp(m, uint64(ms.vL()), 32)
	ms.setL(uint32(v))
	return ok
}

func (ms *matchState) cvt64(m *entry) bool {
	v, ok := applyOp(m, ms.vQ(), 64)
	ms.setQ(v)
	return ok
}

func (ms *matchState) cvtFloat(m *entry) bool {
	f := ms.vF()
	mask := m.numMask()
	if mask != 0 {
		mk := float32(int64(mask))
		if m.flag&flagUnsigned != 0 {
			mk = float32(mask)
		}
		switch m.maskOp & opMask {
		case opAdd:
			f += mk
		case opMinus:
			f -= mk
		case opMultiply:
			f *= mk
		case opDivide:
			if mk == 0 {
				return false
			}
			f /= mk
		}
	}
	ms.setL(math.Float32bits(f))
	return true
}

func (ms *matchState) cvtDouble(m *entry) bool {
	d := ms.vD()
	mask := m.numMask()
	if mask != 0 {
		mk := float64(int64(mask))
		if m.flag&flagUnsigned != 0 {
			mk = float64(mask)
		}
		switch m.maskOp & opMask {
		case opAdd:
			d += mk
		case opMinus:
			d -= mk
		case opMultiply:
			d *= mk
		case opDivide:
			if mk == 0 {
				return false
			}
			d /= mk
		}
	}
	ms.setQ(math.Float64bits(d))
	return true
}

func be16(p []byte) uint16 { return binary.BigEndian.Uint16(p) }
func le16(p []byte) uint16 { return binary.LittleEndian.Uint16(p) }
func be32(p []byte) uint32 { return binary.BigEndian.Uint32(p) }
func le32(p []byte) uint32 { return binary.LittleEndian.Uint32(p) }
func me32(p []byte) uint32 {
	return uint32(p[1])<<24 | uint32(p[0])<<16 | uint32(p[3])<<8 | uint32(p[2])
}
func be64(p []byte) uint64 { return binary.BigEndian.Uint64(p) }
func le64(p []byte) uint64 { return binary.LittleEndian.Uint64(p) }

// mconvert converts the byte order of the value and applies the mask.
func (ms *matchState) mconvert(m *entry, flip bool) bool {
	ok := true
	switch cvtFlip(m.typ, flip) {
	case typeByte:
		ok = ms.cvt8(m)
	case typeShort, typeMsdosdate, typeMsdostime:
		ok = ms.cvt16(m)
	case typeLong, typeDate, typeLdate:
		ok = ms.cvt32(m)
	case typeQuad, typeQdate, typeQldate, typeQwdate, typeOffset:
		ok = ms.cvt64(m)
	case typeString, typeBestring16, typeLestring16, typeOctal:
		ms.val[len(ms.val)-1] = 0
		return true
	case typePstring:
		sz := pstringLengthSize(m)
		if sz < 0 {
			return false
		}
		l := pstringGetLength(m, ms.val[:])
		if l < 0 {
			return false
		}
		max := len(ms.val) - sz
		if l >= max {
			l = max
		}
		copy(ms.val[:], ms.val[sz:sz+l])
		ms.val[l] = 0
		return true
	case typeBeshort, typeBemsdosdate, typeBemsdostime:
		ms.setH(be16(ms.val[:]))
		ok = ms.cvt16(m)
	case typeBelong, typeBedate, typeBeldate:
		ms.setL(be32(ms.val[:]))
		ok = ms.cvt32(m)
	case typeBequad, typeBeqdate, typeBeqldate, typeBeqwdate:
		ms.setQ(be64(ms.val[:]))
		ok = ms.cvt64(m)
	case typeLeshort, typeLemsdosdate, typeLemsdostime:
		ms.setH(le16(ms.val[:]))
		ok = ms.cvt16(m)
	case typeLelong, typeLedate, typeLeldate:
		ms.setL(le32(ms.val[:]))
		ok = ms.cvt32(m)
	case typeLequad, typeLeqdate, typeLeqldate, typeLeqwdate:
		ms.setQ(le64(ms.val[:]))
		ok = ms.cvt64(m)
	case typeMelong, typeMedate, typeMeldate:
		ms.setL(me32(ms.val[:]))
		ok = ms.cvt32(m)
	case typeFloat:
		ok = ms.cvtFloat(m)
	case typeBefloat:
		ms.setL(be32(ms.val[:]))
		ok = ms.cvtFloat(m)
	case typeLefloat:
		ms.setL(le32(ms.val[:]))
		ok = ms.cvtFloat(m)
	case typeDouble:
		ok = ms.cvtDouble(m)
	case typeBedouble:
		ms.setQ(be64(ms.val[:]))
		ok = ms.cvtDouble(m)
	case typeLedouble:
		ms.setQ(le64(ms.val[:]))
		ok = ms.cvtDouble(m)
	case typeRegex, typeSearch, typeDefault, typeClear, typeName, typeUse,
		typeDer, typeGUID, typeLeGUID, typeBeGUID:
		return true
	default:
		ms.setErr(fmt.Errorf("invalid type %d in mconvert()", m.typ))
		return false
	}
	if !ok {
		ms.setErr(fmt.Errorf("zerodivide/overflow/underflow in mconvert()"))
	}
	return ok
}

func pstringGetLength(m *entry, s []byte) int {
	var l int
	switch m.strFlags() & pstringLen {
	case pstring1LE:
		l = int(s[0])
	case pstring2LE:
		l = int(s[1])<<8 | int(s[0])
	case pstring2BE:
		l = int(s[0])<<8 | int(s[1])
	case pstring4LE:
		l = int(uint32(s[3])<<24 | uint32(s[2])<<16 | uint32(s[1])<<8 | uint32(s[0]))
	case pstring4BE:
		l = int(uint32(s[0])<<24 | uint32(s[1])<<16 | uint32(s[2])<<8 | uint32(s[3]))
	default:
		return -1
	}
	if m.strFlags()&pstringLengthIncludesItself != 0 {
		l -= pstringLengthSize(m)
	}
	return l
}

func (ms *matchState) mcopy(typ uint8, indir bool, s []byte, offset uint32, nbytes int, m *entry) {
	size := len(ms.val)
	if !indir {
		switch typ {
		case typeDer, typeSearch:
			off := int(offset)
			if off > nbytes {
				off = nbytes
			}
			ms.search.s = s[off:nbytes]
			ms.search.sLen = nbytes - off
			ms.search.off = off
			return
		case typeRegex:
			if s == nil || uint64(nbytes) < uint64(offset) {
				ms.search.sLen = 0
				ms.search.s = nil
				return
			}
			off := int(offset)
			var linecnt, bytecnt int
			if m.strFlags()&regexLineCount != 0 {
				linecnt = int(m.strRange())
				bytecnt = linecnt * 80
			} else {
				bytecnt = int(m.strRange())
			}
			if bytecnt == 0 || bytecnt > nbytes-off {
				bytecnt = nbytes - off
			}
			if bytecnt > ms.m.regexMax {
				bytecnt = ms.m.regexMax
			}
			buf := s[off:]
			end := bytecnt
			last := end
			lines := linecnt
			b := 0
			for lines > 0 && b < end {
				c := b
				nl := bytes.IndexByte(buf[c:end], '\n')
				if nl >= 0 {
					b = c + nl
				} else {
					cr := bytes.IndexByte(buf[c:end], '\r')
					if cr < 0 {
						break
					}
					b = c + cr
				}
				if b < end-1 && buf[b] == '\r' && buf[b+1] == '\n' {
					b++
				}
				if b < end-1 && buf[b] == '\n' {
					b++
				}
				last = b
				lines--
				b++
			}
			if lines > 0 {
				last = end
			}
			ms.search.s = buf[:last]
			ms.search.sLen = last
			ms.search.off = off
			ms.search.rmLen = 0
			return
		case typeBestring16, typeLestring16:
			off := int(offset)
			if uint64(offset) >= uint64(nbytes) {
				break
			}
			src := off
			if typ == typeBestring16 {
				src++
			}
			for i := range ms.val {
				ms.val[i] = 0
			}
			dst := 0
			edst := len(ms.val) - 1
			for ; src < nbytes; src, dst = src+2, dst+1 {
				if dst >= edst {
					break
				}
				ms.val[dst] = s[src]
				if ms.val[dst] == 0 {
					var nz bool
					if typ == typeBestring16 {
						nz = s[src-1] != 0
					} else {
						nz = src+1 < nbytes && s[src+1] != 0
					}
					if nz {
						ms.val[dst] = ' '
					}
				}
			}
			ms.val[edst] = 0
			if dst < len(ms.val) {
				ms.val[dst] = 0
			}
			return
		case typeString, typePstring:
			if r := int(m.strRange()); r != 0 && r < size {
				size = r
			}
		}
	}
	if typ == typeOffset {
		for i := range ms.val {
			ms.val[i] = 0
		}
		ms.setQ(uint64(offset))
		return
	}
	if uint64(offset) >= uint64(nbytes) {
		for i := range ms.val {
			ms.val[i] = 0
		}
		return
	}
	n := nbytes - int(offset)
	if n > size {
		n = size
	}
	copy(ms.val[:], s[offset:int(offset)+n])
	for i := n; i < len(ms.val); i++ {
		ms.val[i] = 0
	}
}

// offsetOOB reports whether reading i bytes at o is out of bounds of n.
func offsetOOB(n int, o int64, i int) bool {
	if o < 0 {
		return true
	}
	if uint64(o) > uint64(n) {
		return true
	}
	return uint64(i) > uint64(n)-uint64(o)
}

func doOps(m *entry, lhs, off int64) (uint32, bool) {
	const uintMax = math.MaxUint32
	const intMin = math.MinInt32
	if lhs >= uintMax || lhs <= intMin || off >= uintMax || off <= intMin {
		return 0, false
	}
	var offset int64
	if off != 0 {
		switch m.inOp & opMask {
		case opAnd:
			offset = lhs & off
		case opOr:
			offset = lhs | off
		case opXor:
			offset = lhs ^ off
		case opAdd:
			offset = lhs + off
		case opMinus:
			offset = lhs - off
		case opMultiply:
			offset = lhs * off
		case opDivide:
			offset = lhs / off
		case opModulo:
			offset = lhs % off
		}
	} else {
		offset = lhs
	}
	if m.inOp&opInverse != 0 {
		offset = ^offset
	}
	if offset >= uintMax {
		return 0, false
	}
	return uint32(offset), true
}

func (ms *matchState) setOffset(m *entry, bb, b *buffer, o int, contLevel uint32) bool {
	if m.flag&flagOffNegative != 0 {
		if contLevel > 0 && m.flag&(flagOffAdd|flagIndirOffAdd) != 0 {
			goto normal
		}
		if !b.fill() {
			return false
		}
		if o != 0 {
			ms.setErr(fmt.Errorf("non zero offset %d at level %d", o, contLevel))
			return false
		}
		if !b.hasFile {
			if uint64(uint32(m.offset)) > uint64(len(b.fbuf)) {
				return false
			}
			ms.offset = uint32(len(b.fbuf) - int(m.offset))
			ms.eoffset = ms.offset
		} else {
			if uint64(uint32(m.offset)) > uint64(b.elen) {
				return false
			}
			*bb = buffer{fbuf: b.ebuf}
			ms.offset = uint32(b.elen - int(m.offset))
			ms.eoffset = ms.offset
		}
		return true
	}
	if m.flag&flagOffPositive != 0 || contLevel == 0 {
		goto normal
	}
	ms.offset = ms.eoffset + uint32(m.offset)
	return true
normal:
	*bb = buffer{fbuf: b.fbuf}
	if m.flag&flagOffNegative != 0 {
		ms.offset = uint32(-m.offset)
	} else {
		ms.offset = uint32(m.offset)
	}
	ms.eoffset = 0
	return true
}

func sext(signed bool, bits int, v uint64) int64 {
	if !signed {
		switch bits {
		case 8:
			return int64(uint8(v))
		case 16:
			return int64(uint16(v))
		case 32:
			return int64(uint32(v))
		}
		return int64(v)
	}
	switch bits {
	case 8:
		return int64(int8(v))
	case 16:
		return int64(int16(v))
	case 32:
		return int64(int32(v))
	}
	return int64(v)
}

func cvtID3(v uint32) uint32 {
	return (v>>0)&0x7f | ((v>>8)&0x7f)<<7 | ((v>>16)&0x7f)<<14 | ((v>>24)&0x7f)<<21
}

func (ms *matchState) mget(m *entry, b, bb *buffer, o int, contLevel uint32,
	mode uint16, text, flip bool, indirCount, nameCount *int,
	printedSomething, needSeparator, firstline *bool, returnval *int,
	foundMatch *bool) int {

	offset := ms.offset
	s := bb.fbuf
	nbytes := len(bb.fbuf)

	if *indirCount >= ms.m.indirMax {
		ms.setErr(fmt.Errorf("indirect count (%d) exceeded", *indirCount))
		return -1
	}
	if *nameCount >= ms.m.nameMax {
		ms.setErr(fmt.Errorf("name use count (%d) exceeded", *nameCount))
		return -1
	}

	ms.mcopy(m.typ, m.flag&flagIndir != 0, s, offset+uint32(o), nbytes, m)

	if m.flag&flagIndir != 0 {
		off := int64(m.inOffset)
		sgn := m.inOp&opSigned != 0
		if m.inOp&opIndirect != 0 {
			pos := int64(offset) + off
			if offsetOOB(nbytes, pos, 0) {
				return 0
			}
			hb := s[pos:]
			switch op := cvtFlip(m.inType, flip); op {
			case typeByte:
				if offsetOOB(nbytes, pos, 1) {
					return 0
				}
				off = sext(sgn, 8, uint64(hb[0]))
			case typeShort:
				if offsetOOB(nbytes, pos, 2) {
					return 0
				}
				off = sext(sgn, 16, uint64(le16(hb)))
			case typeBeshort:
				if offsetOOB(nbytes, pos, 2) {
					return 0
				}
				off = sext(sgn, 16, uint64(be16(hb)))
			case typeLeshort:
				if offsetOOB(nbytes, pos, 2) {
					return 0
				}
				off = sext(sgn, 16, uint64(le16(hb)))
			case typeLong:
				if offsetOOB(nbytes, pos, 4) {
					return 0
				}
				off = sext(sgn, 32, uint64(le32(hb)))
			case typeBelong, typeBeid3:
				if offsetOOB(nbytes, pos, 4) {
					return 0
				}
				off = sext(sgn, 32, uint64(be32(hb)))
			case typeLeid3, typeLelong:
				if offsetOOB(nbytes, pos, 4) {
					return 0
				}
				off = sext(sgn, 32, uint64(le32(hb)))
			case typeMelong:
				if offsetOOB(nbytes, pos, 4) {
					return 0
				}
				off = sext(sgn, 32, uint64(me32(hb)))
			case typeBequad:
				if offsetOOB(nbytes, pos, 8) {
					return 0
				}
				off = sext(sgn, 64, be64(hb))
			case typeLequad:
				if offsetOOB(nbytes, pos, 8) {
					return 0
				}
				off = sext(sgn, 64, le64(hb))
			case typeOctal:
				if offsetOOB(nbytes, int64(offset), int(m.vallen)) {
					return 0
				}
				ms.val[len(ms.val)-1] = 0
				v, _, _ := cStrtoull(string(ms.vS()), 8)
				off = sext(sgn, 64, v)
			default:
				return 0
			}
		}
		var lhs int64
		var ok bool
		switch inType := cvtFlip(m.inType, flip); inType {
		case typeByte:
			if offsetOOB(nbytes, int64(offset), 1) {
				return 0
			}
			offset, ok = doOps(m, sext(sgn, 8, uint64(ms.vB())), off)
		case typeBeshort:
			if offsetOOB(nbytes, int64(offset), 2) {
				return 0
			}
			offset, ok = doOps(m, sext(sgn, 16, uint64(be16(ms.val[:]))), off)
		case typeLeshort:
			if offsetOOB(nbytes, int64(offset), 2) {
				return 0
			}
			offset, ok = doOps(m, sext(sgn, 16, uint64(le16(ms.val[:]))), off)
		case typeShort:
			if offsetOOB(nbytes, int64(offset), 2) {
				return 0
			}
			offset, ok = doOps(m, sext(sgn, 16, uint64(ms.vH())), off)
		case typeBelong, typeBeid3:
			if offsetOOB(nbytes, int64(offset), 4) {
				return 0
			}
			lhs = int64(be32(ms.val[:]))
			if inType == typeBeid3 {
				lhs = int64(cvtID3(uint32(lhs)))
			}
			offset, ok = doOps(m, sext(sgn, 32, uint64(lhs)), off)
		case typeLelong, typeLeid3:
			if offsetOOB(nbytes, int64(offset), 4) {
				return 0
			}
			lhs = int64(le32(ms.val[:]))
			if inType == typeLeid3 {
				lhs = int64(cvtID3(uint32(lhs)))
			}
			offset, ok = doOps(m, sext(sgn, 32, uint64(lhs)), off)
		case typeMelong:
			if offsetOOB(nbytes, int64(offset), 4) {
				return 0
			}
			offset, ok = doOps(m, sext(sgn, 32, uint64(me32(ms.val[:]))), off)
		case typeLong:
			if offsetOOB(nbytes, int64(offset), 4) {
				return 0
			}
			offset, ok = doOps(m, sext(sgn, 32, uint64(ms.vL())), off)
		case typeLequad:
			if offsetOOB(nbytes, int64(offset), 8) {
				return 0
			}
			offset, ok = doOps(m, sext(sgn, 64, le64(ms.val[:])), off)
		case typeBequad:
			if offsetOOB(nbytes, int64(offset), 8) {
				return 0
			}
			offset, ok = doOps(m, sext(sgn, 64, be64(ms.val[:])), off)
		case typeOctal:
			if offsetOOB(nbytes, int64(offset), int(m.vallen)) {
				return 0
			}
			ms.val[len(ms.val)-1] = 0
			v, _, _ := cStrtoull(string(ms.vS()), 8)
			offset, ok = doOps(m, sext(sgn, 64, v), off)
		default:
			return 0
		}
		if !ok {
			return 0
		}
		if m.flag&flagIndirOffAdd != 0 {
			if contLevel == 0 {
				return 0
			}
			offset += uint32(ms.li[contLevel-1].off)
			if offset == 0 {
				return 0
			}
		}
		ms.mcopy(m.typ, false, s, offset, nbytes, m)
		ms.offset = offset
	}

	switch m.typ {
	case typeByte:
		if offsetOOB(nbytes, int64(offset), 1) {
			return 0
		}
	case typeShort, typeBeshort, typeLeshort:
		if offsetOOB(nbytes, int64(offset), 2) {
			return 0
		}
	case typeLong, typeBelong, typeLelong, typeMelong, typeDate, typeBedate,
		typeLedate, typeMedate, typeLdate, typeBeldate, typeLeldate, typeMeldate,
		typeFloat, typeBefloat, typeLefloat:
		if offsetOOB(nbytes, int64(offset), 4) {
			return 0
		}
	case typeDouble, typeBedouble, typeLedouble:
		if offsetOOB(nbytes, int64(offset), 8) {
			return 0
		}
	case typeLeGUID, typeBeGUID, typeGUID:
		if offsetOOB(nbytes, int64(offset), 16) {
			return 0
		}
	case typeString, typePstring, typeSearch, typeOctal:
		if offsetOOB(nbytes, int64(offset), int(m.vallen)) {
			return 0
		}
	case typeRegex:
		if uint64(nbytes) < uint64(offset) {
			return 0
		}
	case typeIndirect:
		if m.strFlags()&indirectRelative != 0 {
			offset += uint32(o)
		}
		if offset == 0 {
			return 0
		}
		if uint64(nbytes) < uint64(offset) {
			return 0
		}
		saved := ms.out
		ms.out = nil
		*indirCount++
		sbb := &buffer{fbuf: s[offset:nbytes], hasFile: b.hasFile, regular: b.regular, mode: b.mode, filled: true}
		rv := -1
		for _, db := range ms.m.dbs {
			rv = ms.match(db.entries, sbb, 0, flagBinTest, text, false,
				indirCount, nameCount, printedSomething, needSeparator,
				firstline, nil, nil)
			if rv != 0 {
				break
			}
		}
		rbuf := ms.out
		ms.out = saved
		if ms.outErr {
			return -1
		}
		if rv == 1 {
			if ms.flags&noDesc == 0 {
				ms.printf(cSprintf(m.desc, intArg(int64(offset))))
			}
			if len(rbuf) > 0 {
				ms.printf(string(rbuf))
			}
		}
		return rv
	case typeUse:
		if uint64(nbytes) < uint64(offset) {
			return 0
		}
		rbuf := string(m.str)
		if strings.HasPrefix(rbuf, "^") {
			rbuf = rbuf[1:]
			flip = !flip
		}
		ml := ms.m.findName(rbuf)
		if ml == nil {
			ms.setErr(fmt.Errorf("cannot find entry `%s'", rbuf))
			return -1
		}
		savedLi := append([]levelInfo(nil), ms.li...)
		oneedSeparator := *needSeparator
		if m.flag&flagNoSpace != 0 {
			*needSeparator = false
		}
		nfoundMatch := false
		*nameCount++
		eoffset := ms.eoffset
		rv := ms.match(ml, b, int(offset)+o, mode, text, flip, indirCount,
			nameCount, printedSomething, needSeparator, firstline, returnval,
			&nfoundMatch)
		if nfoundMatch {
			ms.setQ(1)
		} else {
			ms.setQ(0)
		}
		*nameCount--
		*foundMatch = *foundMatch || nfoundMatch
		ms.li = savedLi
		if rv != 1 {
			*needSeparator = oneedSeparator
		}
		ms.offset = offset
		ms.eoffset = eoffset
		if rv != 0 {
			return rv
		}
		if *foundMatch {
			return 1
		}
		return 0
	case typeName:
		if ms.flags&noDesc != 0 {
			return 1
		}
		ms.printf(m.desc)
		return 1
	}
	if !ms.mconvert(m, flip) {
		return 0
	}
	return 1
}

// fileStrncmp compares a magic string with data, honouring the string
// modifier flags. It returns 0 on a match.
func fileStrncmp(a, b []byte, length, maxlen int, flags uint32) uint64 {
	ws := flags & (strCompactWhitespace | strCompactOptionalWhitespace)
	be := maxlen
	if be > len(b) {
		be = len(b)
	}
	eb := be
	if ws == 0 {
		eb = length
		if eb > len(b) {
			eb = len(b)
		}
	}
	ai, bi := 0, 0
	geta := func(i int) byte {
		if i < len(a) {
			return a[i]
		}
		return 0
	}
	getb := func(i int) byte {
		if i < len(b) {
			return b[i]
		}
		return 0
	}
	var v int
	length++
	if flags == 0 {
		for {
			length--
			if length <= 0 {
				break
			}
			v = int(getb(bi)) - int(geta(ai))
			bi++
			ai++
			if v != 0 {
				break
			}
		}
		return uint64(int64(v))
	}
	for {
		length--
		if length <= 0 {
			break
		}
		if bi >= eb {
			v = 1
			break
		}
		ca := geta(ai)
		switch {
		case flags&strIgnoreLowercase != 0 && cIsLower(ca):
			v = int(cToLower(getb(bi))) - int(ca)
			bi++
			ai++
		case flags&strIgnoreUppercase != 0 && cIsUpper(ca):
			v = int(cToUpper(getb(bi))) - int(ca)
			bi++
			ai++
		case flags&strCompactWhitespace != 0 && cIsSpace(ca):
			ai++
			if cIsSpace(getb(bi)) {
				bi++
				if !cIsSpace(geta(ai)) {
					for bi < eb && cIsSpace(getb(bi)) {
						bi++
					}
				}
			} else {
				v = 1
			}
		case flags&strCompactOptionalWhitespace != 0 && cIsSpace(ca):
			ai++
			for bi < eb && cIsSpace(getb(bi)) {
				bi++
			}
		default:
			v = int(getb(bi)) - int(ca)
			bi++
			ai++
		}
		if v != 0 {
			break
		}
	}
	if length == 0 && v == 0 && flags&strFullWord != 0 {
		if bi < be && getb(bi) != 0 && !cIsSpace(getb(bi)) {
			v = 1
		}
	}
	return uint64(int64(v))
}

func (ms *matchState) magiccheck(m *entry) int {
	l := m.q
	var v uint64
	switch m.typ {
	case typeByte:
		v = uint64(ms.vB())
	case typeShort, typeBeshort, typeLeshort, typeMsdosdate, typeLemsdosdate,
		typeBemsdosdate, typeMsdostime, typeLemsdostime, typeBemsdostime:
		v = uint64(ms.vH())
	case typeLong, typeBelong, typeLelong, typeMelong, typeDate, typeBedate,
		typeLedate, typeMedate, typeLdate, typeBeldate, typeLeldate, typeMeldate:
		v = uint64(ms.vL())
	case typeQuad, typeLequad, typeBequad, typeQdate, typeBeqdate, typeLeqdate,
		typeQldate, typeBeqldate, typeLeqldate, typeQwdate, typeBeqwdate,
		typeLeqwdate, typeOffset:
		v = ms.vQ()
	case typeFloat, typeBefloat, typeLefloat:
		fl, fv := m.f, ms.vF()
		unordered := fl != fl || fv != fv
		switch m.reln {
		case 'x':
			return 1
		case '!':
			return b2i(unordered || fv != fl)
		case '=':
			return b2i(!unordered && fv == fl)
		case '>':
			return b2i(fv > fl)
		case '<':
			return b2i(fv < fl)
		}
		ms.setErr(fmt.Errorf("cannot happen with float: invalid relation `%c'", m.reln))
		return -1
	case typeDouble, typeBedouble, typeLedouble:
		dl, dv := m.d, ms.vD()
		unordered := dl != dl || dv != dv
		switch m.reln {
		case 'x':
			return 1
		case '!':
			return b2i(unordered || dv != dl)
		case '=':
			return b2i(!unordered && dv == dl)
		case '>':
			return b2i(dv > dl)
		case '<':
			return b2i(dv < dl)
		}
		ms.setErr(fmt.Errorf("cannot happen with double: invalid relation `%c'", m.reln))
		return -1
	case typeDefault, typeClear:
		l, v = 0, 0
	case typeString, typePstring, typeOctal:
		l = 0
		v = fileStrncmp(m.str, ms.val[:], int(m.vallen), len(ms.val), m.strFlags())
	case typeBestring16, typeLestring16:
		l = 0
		v = fileStrncmp(m.str, ms.val[:], int(m.vallen), len(ms.val), 0)
	case typeSearch:
		if ms.search.s == nil {
			return 0
		}
		slen := int(m.vallen)
		l, v = 0, 0
		src := ms.search.s
		if slen > 0 && m.strFlags() == 0 {
			idx := int(m.strRange()) + slen
			if m.strRange() == 0 || ms.search.sLen < idx {
				idx = ms.search.sLen
			}
			found := bytes.Index(src[:idx], m.str[:slen])
			if found < 0 {
				v = 1
				break
			}
			ms.search.off += found
			ms.search.rmLen = ms.search.sLen - found
			break
		}
		for idx := 0; m.strRange() == 0 || idx < int(m.strRange()); idx++ {
			if ms.tick() {
				return -1
			}
			if slen+idx > ms.search.sLen {
				v = 1
				break
			}
			v = fileStrncmp(m.str, src[idx:], slen, ms.search.sLen-idx, m.strFlags())
			if v == 0 {
				ms.search.off += idx
				ms.search.rmLen = ms.search.sLen - idx
				break
			}
		}
	case typeRegex:
		if ms.search.s == nil {
			return 0
		}
		if !m.reOK {
			return 0
		}
		l = 0
		slen := ms.search.sLen
		var subject []byte
		if slen != 0 {
			slen--
			subject = cstr(ms.search.s[:slen])
		}
		str, toByte := regexSubject(subject)
		loc := m.re.FindStringIndex(str)
		if loc == nil {
			v = 1
			break
		}
		so, eo := toByte(loc[0]), toByte(loc[1])
		if eo > slen {
			v = 1
			break
		}
		ms.search.s = ms.search.s[so:]
		ms.search.off += so
		ms.search.rmLen = eo - so
		v = 0
	case typeUse:
		return b2i(ms.vQ() != 0)
	case typeName, typeIndirect:
		return 1
	case typeDer:
		r := ms.derCmp(m)
		if r == -1 {
			return 0
		}
		return r
	case typeBeGUID, typeLeGUID, typeGUID:
		l = 0
		v = uint64(int64(bytes.Compare(m.guid[:], ms.val[:16])))
	default:
		ms.setErr(fmt.Errorf("invalid type %d in magiccheck()", m.typ))
		return -1
	}

	v = signExtend(m, v)

	switch m.reln {
	case 'x':
		return 1
	case '!':
		return b2i(v != l)
	case '=':
		return b2i(v == l)
	case '>':
		if m.flag&flagUnsigned != 0 {
			return b2i(v > l)
		}
		return b2i(int64(v) > int64(l))
	case '<':
		if m.flag&flagUnsigned != 0 {
			return b2i(v < l)
		}
		return b2i(int64(v) < int64(l))
	case '&':
		return b2i(v&l == l)
	case '^':
		return b2i(v&l != l)
	}
	ms.setErr(fmt.Errorf("cannot happen: invalid relation `%c'", m.reln))
	return -1
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
