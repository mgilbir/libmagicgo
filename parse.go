// Behaviour follows apprentice.c from file(1), Copyright (c) Ian F. Darwin and
// Christos Zoulas, distributed under the BSD license in magic/COPYING.

package magic

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// magicEntry is a top-level entry with its continuations.
type magicEntry struct {
	mp []*entry
}

// ParseError describes a problem in a magic file.
type ParseError struct {
	File string
	Line int // 0 if the problem is not tied to a line
	Msg  string
	Err  error // underlying error, if any (for example a read error)
}

func (e *ParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s, %d: %s", e.File, e.Line, e.Msg)
	}
	return fmt.Sprintf("%s: %s", e.File, e.Msg)
}

// Unwrap returns the underlying error, if any.
func (e *ParseError) Unwrap() error { return e.Err }

// loader parses magic files into a database.
type loader struct {
	errs     []error
	warnings []*ParseError
	sets     [2][]*magicEntry

	file string
	line int

	lastContLevel uint32
	lastCond      []uint8

	// The most recent warning and its line, so that the error for a
	// rejected line can say why it was rejected.
	lastWarn     string
	lastWarnLine int
}

func (l *loader) warn(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	l.warnings = append(l.warnings, &ParseError{File: l.file, Line: l.line, Msg: msg})
	l.lastWarn, l.lastWarnLine = msg, l.line
}

func (l *loader) error(format string, args ...any) {
	l.errs = append(l.errs, &ParseError{File: l.file, Line: l.line, Msg: fmt.Sprintf(format, args...)})
}

// The first bytes of a compiled magic database (MAGICNO in file.h), in
// either byte order.
var mgcMagic = [2][]byte{{0x1c, 0x04, 0x1e, 0xf1}, {0xf1, 0x1e, 0x04, 0x1c}}

// loadFile parses one magic file.
func (l *loader) loadFile(name string, r io.Reader) {
	l.file = name
	l.line = 0
	l.lastWarnLine = 0
	base := path.Base(filepath.ToSlash(name))
	br := bufio.NewReaderSize(r, 64*1024)

	// A compiled database is what libmagic users pass around. Parsing it
	// as text would produce one meaningless error per "line".
	if head, _ := br.Peek(4); bytes.Equal(head, mgcMagic[0]) || bytes.Equal(head, mgcMagic[1]) {
		l.errs = append(l.errs, &ParseError{File: name, Msg: "this is a compiled magic database (magic.mgc), " +
			"which is not supported; use the magic source files it was compiled from"})
		return
	}

	var me *magicEntry
	add := func() {
		if me != nil {
			i := 0
			if me.mp[0].typ == typeName {
				i = 1
			}
			l.sets[i] = append(l.sets[i], me)
		}
		me = nil
	}
	for {
		raw, err := br.ReadString('\n')
		if err != nil && err != io.EOF {
			// A database cut short by a read error must not load:
			// the missing entries would silently never match.
			l.errs = append(l.errs, &ParseError{File: name, Line: l.line + 1,
				Msg: "read error: " + err.Error(), Err: err})
			break
		}
		if len(raw) == 0 {
			break
		}
		l.line++
		line := strings.TrimRight(raw, "\n")
		// The C implementation works on NUL-terminated strings.
		if i := strings.IndexByte(line, 0); i >= 0 {
			line = line[:i]
		}
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if line[0] == '!' && at(line, 1) == ':' {
			l.parseBang(me, line)
			continue
		}
	again:
		var nme *magicEntry
		switch rv := l.parse(me, &nme, line, base); rv {
		case 0:
			if nme != nil {
				me = nme
			}
		case 1:
			add()
			goto again
		default:
		}
		if err == io.EOF {
			break
		}
	}
	add()
}

var bangs = []string{"mime", "apple", "ext", "strength"}

func (l *loader) parseBang(me *magicEntry, line string) {
	rest := line[2:]
	for _, b := range bangs {
		if len(rest) > len(b) && strings.HasPrefix(rest, b) {
			if me == nil {
				l.error("No current entry for :!%s type", b)
				return
			}
			arg := rest[len(b):]
			switch b {
			case "mime":
				l.parseExtra(me, arg, "MIME", "+-/.$?:{};=", maxMime, true)
			case "apple":
				l.parseExtra(me, arg, "APPLE", "!+-./?", 8, false)
			case "ext":
				l.parseExtra(me, arg, "EXTENSION", ",!+-/@?_$&~.", maxExt, false)
			case "strength":
				l.parseStrength(me, arg)
			}
			return
		}
	}
	l.error("Unknown !: entry `%s'", line)
}

func goodchar(c byte, extra string) bool {
	return (c < 0x80 && cIsAlnum(c)) || (c != 0 && strings.IndexByte(extra, c) >= 0)
}

func (l *loader) parseExtra(me *magicEntry, line, name, extra string, size int, nt bool) {
	m := me.mp[len(me.mp)-1]
	var cur *string
	switch name {
	case "MIME":
		cur = &m.mime
	case "APPLE":
		cur = &m.apple
	default:
		cur = &m.ext
	}
	if *cur != "" {
		l.warn("Current entry already has a %s type `%s', new type `%s'", name, *cur, line)
		l.error("duplicate %s type", name)
		return
	}
	if m.desc == "" {
		l.warn("Current entry does not yet have a description for adding a %s type", name)
		l.error("no description for %s type", name)
		return
	}
	i := 0
	for i < len(line) && cIsSpace(line[i]) && line[i] < 0x80 {
		i++
	}
	line = line[i:]
	i = 0
	for i < len(line) && i < size && goodchar(line[i], extra) {
		i++
	}
	val := line[:i]
	if i == size && i < len(line) {
		if nt {
			val = val[:size-1]
		}
		l.warn("%s type `%s' truncated %d", name, line, i)
	} else if i < len(line) && !cIsSpace(line[i]) && !goodchar(line[i], extra) {
		l.warn("%s type `%s' has bad char '%c'", name, line, line[i])
	}
	if i == 0 {
		l.error("Bad magic entry '%s'", line)
		return
	}
	*cur = val
}

func (l *loader) parseStrength(me *magicEntry, line string) {
	m := me.mp[0]
	if m.factorOp != 0 {
		l.warn("Current entry already has a strength type: %c %d", m.factorOp, m.factor)
		l.error("duplicate strength")
		return
	}
	if m.typ == typeName {
		l.warn("Strength setting is not supported in \"name\" magic entries")
		l.error("strength in name entry")
		return
	}
	i := 0
	for i < len(line) && cIsSpace(line[i]) {
		i++
	}
	switch c := at(line, i); c {
	case 0:
	case '+', '-', '*', '/':
		m.factorOp = c
		i++
	default:
		l.warn("Unknown factor op `%c'", c)
		l.error("bad strength")
		return
	}
	for i < len(line) && cIsSpace(line[i]) {
		i++
	}
	factor, n, _ := cStrtoull(line[i:], 0)
	rest := line[i+n:]
	bad := false
	if factor > 255 {
		l.warn("Too large factor `%d'", factor)
		bad = true
	} else if len(rest) > 0 && !cIsSpace(rest[0]) {
		l.warn("Bad factor `%s'", line[i:])
		bad = true
	} else if factor == 0 && m.factorOp == '/' {
		l.warn("Cannot have factor op `%c' and factor %d", m.factorOp, factor)
		bad = true
	}
	if bad {
		m.factorOp = 0
		m.factor = 0
		l.error("bad strength")
		return
	}
	m.factor = uint8(factor)
}

func (l *loader) setLastCond(level uint32, c uint8) {
	for uint32(len(l.lastCond)) <= level {
		l.lastCond = append(l.lastCond, condNone)
	}
	l.lastCond[level] = c
}

func (l *loader) getLastCond(level uint32) uint8 {
	if uint32(len(l.lastCond)) <= level {
		return condNone
	}
	return l.lastCond[level]
}

func (l *loader) checkCond(cond uint8, level uint32) bool {
	last := l.getLastCond(level)
	switch cond {
	case condIf:
		if last != condNone && last != condElif {
			l.warn("syntax error: `if'")
			return false
		}
		last = condIf
	case condElif:
		if last != condIf && last != condElif {
			l.warn("syntax error: `elif'")
			return false
		}
		last = condElif
	case condElse:
		if last != condIf && last != condElif {
			l.warn("syntax error: `else'")
			return false
		}
		last = condNone
	case condNone:
		last = condNone
	}
	l.setLastCond(level, last)
	return true
}

func eatab(s string, i int) int {
	for i < len(s) && s[i] < 0x80 && cIsSpace(s[i]) {
		i++
	}
	return i
}

func getOp(c byte) int {
	switch c {
	case '&':
		return opAnd
	case '|':
		return opOr
	case '^':
		return opXor
	case '+':
		return opAdd
	case '-':
		return opMinus
	case '*':
		return opMultiply
	case '/':
		return opDivide
	case '%':
		return opModulo
	}
	return -1
}

func getType(tbl []typeInfo, s string) (uint8, int) {
	for _, t := range tbl {
		if t.typ == typeInvalid {
			continue
		}
		if strings.HasPrefix(s, t.name) {
			return t.typ, len(t.name)
		}
	}
	return typeInvalid, 0
}

func getStandardIntegerType(s string) (uint8, int) {
	if len(s) < 2 {
		return typeInvalid, 0
	}
	c := s[1]
	switch {
	case cIsAlpha(c):
		switch c {
		case 'C':
			return typeByte, 2
		case 'S':
			return typeShort, 2
		case 'I', 'L':
			return typeLong, 2
		case 'Q':
			return typeQuad, 2
		}
		return typeInvalid, 0
	case cIsDigit(c):
		if cIsDigit(at(s, 2)) {
			return typeInvalid, 0
		}
		switch c {
		case '1':
			return typeByte, 2
		case '2':
			return typeShort, 2
		case '4':
			return typeLong, 2
		case '8':
			return typeQuad, 2
		}
		return typeInvalid, 0
	}
	return typeLong, 1
}

// parse parses one line. It returns 1 when a new top-level entry starts and
// the current one must be flushed first, 0 on success and -1 on error.
func (l *loader) parse(me *magicEntry, nme **magicEntry, line, base string) int {
	s := line
	i := 0
	var contLevel uint32
	for at(s, i) == '>' {
		i++
		contLevel++
	}
	if contLevel == 0 || contLevel > l.lastContLevel {
		l.setLastCond(contLevel, condNone)
	}
	l.lastContLevel = contLevel

	var m *entry
	if contLevel != 0 {
		if me == nil {
			l.error("No current entry for continuation")
			return -1
		}
		last := me.mp[len(me.mp)-1]
		if int(contLevel)-int(last.contLevel) > 1 {
			l.warn("New continuation level %d is more than one larger than current level %d", contLevel, last.contLevel)
		}
		m = &entry{contLevel: uint8(contLevel)}
		me.mp = append(me.mp, m)
	} else {
		if me != nil {
			return 1
		}
		m = &entry{}
		*nme = &magicEntry{mp: []*entry{m}}
	}
	m.lineno = uint32(l.line)
	m.file = base

	if at(s, i) == '&' {
		i++
		m.flag |= flagOffAdd
	}
	if at(s, i) == '(' {
		i++
		m.flag |= flagIndir
		if m.flag&flagOffAdd != 0 {
			m.flag = m.flag&^flagOffAdd | flagIndirOffAdd
		}
		if at(s, i) == '&' {
			i++
			m.flag |= flagOffAdd
		}
	}
	if m.contLevel == 0 && m.flag&(flagOffAdd|flagIndirOffAdd) != 0 {
		l.warn("relative offset at level 0")
		return l.fail(me, nme, contLevel)
	}
	if c := at(s, i); c == '-' || c == '+' {
		i++
		if c == '-' {
			m.flag |= flagOffNegative
		} else {
			m.flag |= flagOffPositive
		}
	}
	off, n, _ := cStrtol(s[i:], 0)
	if n == 0 {
		l.warn("offset `%s' invalid", s[i:])
		return l.fail(me, nme, contLevel)
	}
	m.offset = int32(off)
	i += n

	if m.flag&flagIndir != 0 {
		m.inType = typeLong
		m.inOffset = 0
		m.inOp = 0
		if c := at(s, i); c == '.' || c == ',' {
			if c == ',' {
				m.inOp |= opSigned
			}
			i++
			switch at(s, i) {
			case 'l':
				m.inType = typeLelong
			case 'L':
				m.inType = typeBelong
			case 'm':
				m.inType = typeMelong
			case 'h', 's':
				m.inType = typeLeshort
			case 'H', 'S':
				m.inType = typeBeshort
			case 'c', 'b', 'C', 'B':
				m.inType = typeByte
			case 'e', 'f', 'g':
				m.inType = typeLedouble
			case 'E', 'F', 'G':
				m.inType = typeBedouble
			case 'i':
				m.inType = typeLeid3
			case 'I':
				m.inType = typeBeid3
			case 'o':
				m.inType = typeOctal
			case 'q':
				m.inType = typeLequad
			case 'Q':
				m.inType = typeBequad
			default:
				l.warn("indirect offset type `%c' invalid", at(s, i))
				return l.fail(me, nme, contLevel)
			}
			i++
		}
		if at(s, i) == '~' {
			m.inOp |= opInverse
			i++
		}
		if op := getOp(at(s, i)); op != -1 {
			m.inOp |= uint8(op)
			i++
		}
		if at(s, i) == '(' {
			m.inOp |= opIndirect
			i++
		}
		if c := at(s, i); cIsDigit(c) || c == '-' {
			v, n, _ := cStrtol(s[i:], 0)
			if n == 0 {
				l.warn("in_offset `%s' invalid", s[i:])
				return l.fail(me, nme, contLevel)
			}
			m.inOffset = int32(v)
			i += n
		}
		ok := at(s, i) == ')'
		i++
		if ok && m.inOp&opIndirect != 0 {
			ok = at(s, i) == ')'
			i++
		}
		if !ok {
			l.warn("missing ')' in indirect offset")
			return l.fail(me, nme, contLevel)
		}
	}
	i = eatab(s, i)

	m.cond = condNone
	for _, c := range []struct {
		name string
		cond uint8
	}{{"if", condIf}, {"elif", condElif}, {"else", condElse}} {
		if strings.HasPrefix(s[i:], c.name) && cIsSpace(at(s, i+len(c.name))) {
			m.cond = c.cond
			i += len(c.name)
			break
		}
	}
	if !l.checkCond(m.cond, contLevel) {
		return l.fail(me, nme, contLevel)
	}
	i = eatab(s, i)

	// Type.
	if at(s, i) == 'u' {
		t, n := getType(typeTable, s[i+1:])
		if t != typeInvalid {
			i += 1 + n
		} else {
			t, n = getStandardIntegerType(s[i:])
			i += n
		}
		m.typ = t
		if t != typeInvalid {
			m.flag |= flagUnsigned
		}
	} else {
		t, n := getType(typeTable, s[i:])
		if t != typeInvalid {
			i += n
		} else if at(s, i) == 'd' {
			t, n = getStandardIntegerType(s[i:])
			i += n
		} else if at(s, i) == 's' && !cIsAlpha(at(s, i+1)) {
			t = typeString
			i++
		}
		m.typ = t
	}
	if m.typ == typeInvalid {
		t, n := getType(specialTable, s[i:])
		m.typ = t
		i += n
	}
	if m.typ == typeInvalid {
		l.warn("type `%s' invalid", s[i:])
		return l.fail(me, nme, contLevel)
	}
	if m.typ == typeName && contLevel != 0 {
		l.warn("`name%s' entries can only be declared at top level", s[i:])
		return l.fail(me, nme, contLevel)
	}

	m.maskOp = 0
	if at(s, i) == '~' {
		if !isStringType(m.typ) {
			m.maskOp |= opInverse
		} else {
			l.warn("'~' invalid for string types")
		}
		i++
	}
	m.setStrRange(0)
	if m.typ == typePstring {
		m.setStrFlags(pstring1LE)
	} else {
		m.setStrFlags(0)
	}
	if op := getOp(at(s, i)); op != -1 {
		if isStringType(m.typ) {
			if op != opDivide {
				l.warn("invalid string/indirect op: `%c'", at(s, i))
				return l.fail(me, nme, contLevel)
			}
			var ok bool
			if m.typ == typeIndirect {
				i, ok = l.parseIndirectModifier(m, s, i)
			} else {
				i, ok = l.parseStringModifier(m, s, i)
			}
			if !ok {
				return l.fail(me, nme, contLevel)
			}
		} else {
			i++
			m.maskOp |= uint8(op)
			v, n, _ := cStrtoull(s[i:], 0)
			i += n
			m.u = signExtend(m, v)
			i = eatsize(s, i)
		}
	}
	i = eatab(s, i)

	switch c := at(s, i); c {
	case '>', '<':
		m.reln = c
		i++
		if at(s, i) == '=' {
			l.warn("%c= not supported", c)
			return l.fail(me, nme, contLevel)
		}
	case '&', '^', '=':
		m.reln = c
		i++
		if at(s, i) == '=' {
			i++
		}
	case '!':
		m.reln = c
		i++
	default:
		m.reln = '='
		if c == 'x' {
			if n := at(s, i+1); n == 0 || (n < 0x80 && cIsSpace(n)) {
				m.reln = 'x'
				i++
			}
		}
	}

	if m.reln != 'x' {
		if i >= len(s) {
			l.warn("incomplete magic `%s'", line)
			return l.fail(me, nme, contLevel)
		}
		var ok bool
		i, ok = l.getValue(m, s, i)
		if !ok {
			return l.fail(me, nme, contLevel)
		}
	}

	i = eatab(s, i)
	if at(s, i) == '\b' {
		i++
		m.flag |= flagNoSpace
	} else if at(s, i) == '\\' && at(s, i+1) == 'b' {
		i += 2
		m.flag |= flagNoSpace
	}
	desc := s[min(i, len(s)):]
	if len(desc) >= maxDesc {
		desc = desc[:maxDesc-1]
		l.warn("description `%s' truncated", desc)
	}
	m.desc = desc
	if !l.checkFormat(m) {
		return l.fail(me, nme, contLevel)
	}
	return 0
}

// fail records an error for the current line. Upstream leaves the partially
// parsed line in place for continuation lines, and drops a new top-level
// entry.
func (l *loader) fail(me *magicEntry, nme **magicEntry, contLevel uint32) int {
	if l.lastWarnLine == l.line && l.lastWarn != "" {
		l.error("invalid magic line: %s", l.lastWarn)
	} else {
		l.error("invalid magic line")
	}
	if contLevel != 0 && me != nil {
		me.mp = me.mp[:len(me.mp)-1]
	} else {
		*nme = nil
	}
	return -1
}

func eatsize(s string, i int) int {
	if cToLower(at(s, i)) == 'u' {
		i++
	}
	switch cToLower(at(s, i)) {
	case 'l', 's', 'h', 'b', 'c':
		i++
	}
	return i
}

func (l *loader) parseIndirectModifier(m *entry, s string, i int) (int, bool) {
	for {
		i++
		c := at(s, i)
		if cIsSpace(c) {
			return i, true
		}
		if c == 'r' {
			m.setStrFlags(m.strFlags() | indirectRelative)
			continue
		}
		l.warn("indirect modifier `%c' invalid", c)
		return i, false
	}
}

func (l *loader) parseStringModifier(m *entry, s string, i int) (int, bool) {
	haveRange := false
	setLen := func(v uint32) {
		m.setStrFlags(m.strFlags()&^pstringLen | v)
	}
	for {
		i++
		c := at(s, i)
		if cIsSpace(c) {
			break
		}
		bad := false
		switch c {
		case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			if haveRange {
				l.warn("multiple ranges")
			}
			haveRange = true
			v, n, _ := cStrtoull(s[i:], 0)
			m.setStrRange(uint32(v))
			if m.strRange() == 0 {
				l.warn("zero range")
			}
			i += n - 1
		case 'W':
			m.setStrFlags(m.strFlags() | strCompactWhitespace)
		case 'w':
			m.setStrFlags(m.strFlags() | strCompactOptionalWhitespace)
		case 'c':
			m.setStrFlags(m.strFlags() | strIgnoreLowercase)
		case 'C':
			m.setStrFlags(m.strFlags() | strIgnoreUppercase)
		case 's':
			m.setStrFlags(m.strFlags() | regexOffsetStart)
		case 'b':
			m.setStrFlags(m.strFlags() | strBinTest)
		case 't':
			m.setStrFlags(m.strFlags() | strTextTest)
		case 'T':
			m.setStrFlags(m.strFlags() | strTrim)
		case 'f':
			m.setStrFlags(m.strFlags() | strFullWord)
		case 'B':
			if m.typ != typePstring {
				bad = true
			} else {
				setLen(pstring1LE)
			}
		case 'H':
			if m.typ != typePstring {
				bad = true
			} else {
				setLen(pstring2BE)
			}
		case 'h':
			if m.typ != typePstring {
				bad = true
			} else {
				setLen(pstring2LE)
			}
		case 'L':
			if m.typ != typePstring {
				bad = true
			} else {
				setLen(pstring4BE)
			}
		case 'l':
			if m.typ != typePstring && m.typ != typeRegex {
				bad = true
			} else {
				setLen(pstring4LE)
			}
		case 'J':
			if m.typ != typePstring {
				bad = true
			} else {
				m.setStrFlags(m.strFlags() | pstringLengthIncludesItself)
			}
		default:
			bad = true
		}
		if bad {
			l.warn("string modifier `%c' invalid", c)
			return i, false
		}
		if at(s, i+1) == '/' && !cIsSpace(at(s, i+2)) {
			i++
		}
	}
	if !l.stringModifierCheck(m) {
		return i, false
	}
	return i, true
}

func (l *loader) stringModifierCheck(m *entry) bool {
	f := m.strFlags()
	if (m.typ != typeRegex || f&regexLineCount == 0) &&
		(m.typ != typePstring && f&pstringLen != 0) {
		l.warn("'/BHhLl' modifiers are only allowed for pascal strings")
		return false
	}
	switch m.typ {
	case typeBestring16, typeLestring16:
		if f != 0 {
			l.warn("no modifiers allowed for 16-bit strings")
			return false
		}
	case typeString, typePstring:
		if f&regexOffsetStart != 0 {
			l.warn("'/s' only allowed on regex and search")
			return false
		}
	case typeSearch:
		if m.strRange() == 0 {
			l.warn("missing range; defaulting to %d", stringDefaultRange)
			m.setStrRange(stringDefaultRange)
			return false
		}
	case typeRegex:
		if f&strCompactWhitespace != 0 {
			l.warn("'/W' not allowed on regex")
			return false
		}
		if f&strCompactOptionalWhitespace != 0 {
			l.warn("'/w' not allowed on regex")
			return false
		}
	default:
		l.warn("coding error: m->type=%d", m.typ)
		return false
	}
	return true
}

func typeSize(t uint8) int {
	switch t {
	case typeByte:
		return 1
	case typeShort, typeLeshort, typeBeshort, typeMsdosdate, typeBemsdosdate,
		typeLemsdosdate, typeMsdostime, typeBemsdostime, typeLemsdostime:
		return 2
	case typeLong, typeLelong, typeBelong, typeMelong, typeDate, typeLedate,
		typeBedate, typeMedate, typeLdate, typeLeldate, typeBeldate, typeMeldate,
		typeFloat, typeBefloat, typeLefloat, typeBeid3, typeLeid3:
		return 4
	case typeQuad, typeBequad, typeLequad, typeQdate, typeLeqdate, typeBeqdate,
		typeQldate, typeLeqldate, typeBeqldate, typeQwdate, typeLeqwdate,
		typeBeqwdate, typeDouble, typeBedouble, typeLedouble, typeOffset,
		typeBevarint, typeLevarint:
		return 8
	case typeLeGUID, typeBeGUID, typeGUID:
		return 16
	}
	return -1
}

// signExtend sign extends v according to the type of m, unless the entry is
// unsigned.
func signExtend(m *entry, v uint64) uint64 {
	if m.flag&flagUnsigned != 0 {
		return v
	}
	switch m.typ {
	case typeByte:
		return uint64(int64(int8(v)))
	case typeShort, typeBeshort, typeLeshort:
		return uint64(int64(int16(v)))
	case typeDate, typeBedate, typeLedate, typeMedate, typeLdate, typeBeldate,
		typeLeldate, typeMeldate, typeLong, typeBelong, typeLelong, typeMelong,
		typeFloat, typeBefloat, typeLefloat, typeMsdosdate, typeBemsdosdate,
		typeLemsdosdate, typeMsdostime, typeBemsdostime, typeLemsdostime:
		return uint64(int64(int32(v)))
	}
	return v
}

func (l *loader) getValue(m *entry, s string, i int) (int, bool) {
	switch m.typ {
	case typeBestring16, typeLestring16, typeString, typePstring, typeRegex,
		typeSearch, typeName, typeUse, typeDer, typeOctal:
		j, ok := l.getStr(m, s, i)
		if !ok {
			l.warn("cannot get string from `%s'", s[i:])
			return j, false
		}
		if m.typ == typeRegex {
			pat := string(cstr(m.str))
			if !l.checkRegex(pat) {
				return j, false
			}
			re, err := compileRegex(pat, m.strFlags()&strIgnoreCase != 0)
			if err != nil {
				// POSIX accepted it (we hope) but Go cannot express it;
				// the entry will never match.
				l.warn("regex `%s' not supported: %v", m.str, err)
			} else {
				m.re = re
				m.reOK = true
			}
		}
		return j, true
	}
	if m.reln == 'x' {
		return i, true
	}
	switch m.typ {
	case typeFloat, typeBefloat, typeLefloat:
		v, n, ok := cStrtod(s[i:])
		m.f = float32(v)
		if ok {
			i += n
		}
		return i, true
	case typeDouble, typeBedouble, typeLedouble:
		v, n, ok := cStrtod(s[i:])
		m.d = v
		if ok {
			i += n
		}
		return i, true
	case typeBeGUID, typeLeGUID, typeGUID:
		g, ok := parseGUID(s[i:])
		if !ok {
			l.warn("Error parsing guid `%s'", s[i:])
			return i, false
		}
		m.guid = g
		return i + 36, true
	}
	ull, n, ovf := cStrtoull(s[i:], 0)
	m.q = signExtend(m, ull)
	if n == 0 {
		l.warn("Unparsable number `%s'", s[i:])
		return i, false
	}
	ts := typeSize(m.typ)
	if ts < 0 {
		l.warn("Expected numeric type got `%s'", typeNames[m.typ])
		return i, false
	}
	q := i
	for q < len(s) && cIsSpace(s[q]) {
		q++
	}
	if at(s, q) == '-' && ull != math.MaxUint64 {
		ull = -ull
	}
	var x uint64
	var y bool
	switch ts {
	case 1:
		x = ull &^ 0xff
		y = x&^0xff != ^uint64(0xff)
	case 2:
		x = ull &^ 0xffff
		y = x&^0xffff != ^uint64(0xffff)
	case 4:
		x = ull &^ 0xffffffff
		y = x&^0xffffffff != ^uint64(0xffffffff)
	}
	if x != 0 && y {
		l.warn("Overflow for numeric type `%s' value %#x", typeNames[m.typ], ull)
		return i, false
	}
	if !ovf {
		i += n
		i = eatsize(s, i)
	}
	return i, true
}

func hexToInt(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// getStr converts a string with C escapes up to the first unescaped
// whitespace.
func (l *loader) getStr(m *entry, s string, i int) (int, bool) {
	var p []byte
	for {
		c := at(s, i)
		i++
		if c == 0 {
			i--
			break
		}
		if cIsSpace(c) {
			i--
			break
		}
		if len(p) >= maxString-1 {
			l.error("string too long: `%s'", s)
			return i, false
		}
		if c != '\\' {
			p = append(p, c)
			continue
		}
		c = at(s, i)
		i++
		switch c {
		case 0:
			i--
			goto out
		case 'a':
			p = append(p, '\a')
		case 'b':
			p = append(p, '\b')
		case 'f':
			p = append(p, '\f')
		case 'n':
			p = append(p, '\n')
		case 'r':
			p = append(p, '\r')
		case 't':
			p = append(p, '\t')
		case 'v':
			p = append(p, '\v')
		case '0', '1', '2', '3', '4', '5', '6', '7':
			val := int(c - '0')
			c = at(s, i)
			i++
			if c >= '0' && c <= '7' {
				val = val<<3 | int(c-'0')
				c = at(s, i)
				i++
				if c >= '0' && c <= '7' {
					val = val<<3 | int(c-'0')
				} else {
					i--
				}
			} else {
				i--
			}
			p = append(p, byte(val))
		case 'x':
			val := int('x')
			d := hexToInt(at(s, i))
			i++
			if d >= 0 {
				val = d
				d = hexToInt(at(s, i))
				i++
				if d >= 0 {
					val = val<<4 + d
				} else {
					i--
				}
			} else {
				i--
			}
			p = append(p, byte(val))
		default:
			p = append(p, c)
		}
	}
out:
	m.str = p
	m.vallen = uint8(len(p))
	if m.typ == typePstring {
		sz := pstringLengthSize(m)
		if sz < 0 || len(p)+sz > maxString {
			return i, false
		}
		m.vallen += uint8(sz)
	}
	return i, true
}

func pstringLengthSize(m *entry) int {
	switch m.strFlags() & pstringLen {
	case pstring1LE:
		return 1
	case pstring2LE, pstring2BE:
		return 2
	case pstring4LE, pstring4BE:
		return 4
	}
	return -1
}

func (l *loader) checkRegex(pat string) bool {
	var oc byte
	const wild = "?*+{"
	for p := 0; p < len(pat); p++ {
		c := pat[p]
		if oc != 0 && strings.IndexByte(wild, oc) >= 0 && strings.IndexByte(wild, c) >= 0 {
			l.warn("repetition-operator operand `%c%c' invalid in regex `%s'", oc, c, pat)
			l.error("invalid regex")
			return false
		}
		if c == '{' {
			if oc == '}' {
				l.warn("cascading repetition operators in regex `%s'", pat)
				l.error("invalid regex")
				return false
			}
			v, n, _ := cStrtoull(pat[p+1:], 10)
			if n > 0 && v > 1000 {
				l.warn("bounds too large %d in regex `%s'", v, pat)
				l.error("invalid regex")
				return false
			}
			if e := p + 1 + n; at(pat, e) == ',' {
				v, n, _ = cStrtoull(pat[e+1:], 10)
				if n > 0 && v > 1000 {
					l.warn("bounds too large %d in regex `%s'", v, pat)
					l.error("invalid regex")
					return false
				}
			}
		}
		oc = c
		if cIsPrint(c) || cIsSpace(c) || c == '\b' || c == 0x8a {
			continue
		}
		l.warn("non-ascii characters in regex \\%#o `%s'", c, pat)
		l.error("invalid regex")
		return false
	}
	return true
}

// parseGUID parses XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX into the in-memory
// layout used by upstream on little-endian hosts.
func parseGUID(s string) ([16]byte, bool) {
	var g [16]byte
	if len(s) < 36 {
		return g, false
	}
	hex := func(t string) (uint64, bool) {
		v, err := strconv.ParseUint(t, 16, 64)
		return v, err == nil
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return g, false
	}
	d1, ok1 := hex(s[0:8])
	d2, ok2 := hex(s[9:13])
	d3, ok3 := hex(s[14:18])
	if !ok1 || !ok2 || !ok3 {
		return g, false
	}
	g[0], g[1], g[2], g[3] = byte(d1), byte(d1>>8), byte(d1>>16), byte(d1>>24)
	g[4], g[5] = byte(d2), byte(d2>>8)
	g[6], g[7] = byte(d3), byte(d3>>8)
	rest := s[19:23] + s[24:36]
	for k := 0; k < 8; k++ {
		v, ok := hex(rest[2*k : 2*k+2])
		if !ok {
			return g, false
		}
		g[8+k] = byte(v)
	}
	return g, true
}

// cStrtod mimics strtod(3) for the inputs that appear in magic files.
func cStrtod(s string) (float64, int, bool) {
	i := 0
	for i < len(s) && cIsSpace(s[i]) {
		i++
	}
	start := i
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	if strings.HasPrefix(strings.ToLower(s[i:]), "0x") {
		j := i + 2
		for j < len(s) && (hexToInt(s[j]) >= 0 || s[j] == '.') {
			j++
		}
		if j < len(s) && (s[j]|0x20) == 'p' {
			k := j + 1
			if k < len(s) && (s[k] == '+' || s[k] == '-') {
				k++
			}
			if k < len(s) && cIsDigit(s[k]) {
				for k < len(s) && cIsDigit(s[k]) {
					k++
				}
				j = k
			}
		}
		t := s[start:j]
		if !strings.ContainsAny(strings.ToLower(t), "p") {
			t += "p0"
		}
		v, err := strconv.ParseFloat(t, 64)
		if err != nil {
			return 0, 0, false
		}
		return v, j, true
	}
	digits := 0
	for i < len(s) && cIsDigit(s[i]) {
		i++
		digits++
	}
	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && cIsDigit(s[i]) {
			i++
			digits++
		}
	}
	if digits == 0 {
		low := strings.ToLower(s[start:])
		sign := ""
		if low != "" && (low[0] == '+' || low[0] == '-') {
			sign = low[:1]
			low = low[1:]
		}
		for _, w := range []string{"infinity", "inf", "nan"} {
			if strings.HasPrefix(low, w) {
				v, _ := strconv.ParseFloat(sign+w, 64)
				return v, start + len(sign) + len(w), true
			}
		}
		return 0, 0, true
	}
	if i < len(s) && (s[i]|0x20) == 'e' {
		k := i + 1
		if k < len(s) && (s[k] == '+' || s[k] == '-') {
			k++
		}
		if k < len(s) && cIsDigit(s[k]) {
			for k < len(s) && cIsDigit(s[k]) {
				k++
			}
			i = k
		}
	}
	v, err := strconv.ParseFloat(s[start:i], 64)
	if err != nil {
		// ERANGE: strtod sets errno and the pointer is not advanced by
		// the caller.
		return v, i, false
	}
	return v, i, true
}

// checkFormat validates the printf-style format in the description against
// the type of the entry.
func (l *loader) checkFormat(m *entry) bool {
	idx := strings.IndexByte(m.desc, '%')
	if idx < 0 {
		return true
	}
	if typeFormats[m.typ] == fmtNone {
		l.warn("No format string for `%s' with description `%s'", typeNames[m.typ], m.desc)
		return false
	}
	ptr := m.desc[idx+1:]
	if estr, ok := checkFormatType(ptr, m.typ); !ok {
		l.warn("Printf format is %s for type `%s' in description `%s'", estr, typeNames[m.typ], m.desc)
		return false
	}
	// Skip the conversion we just validated and look for another one.
	rest := ptr
	if j := strings.IndexByte(rest, '%'); j >= 0 {
		l.warn("Too many format strings (should have at most one) for `%s' with description `%s'", typeNames[m.typ], m.desc)
		return false
	}
	return true
}

func checkFormatType(ptr string, typ uint8) (string, bool) {
	if ptr == "" {
		return "missing format spec", false
	}
	i := 0
	checkLen := func() bool {
		cnt, ln := 0, 0
		for i < len(ptr) && cIsDigit(ptr[i]) {
			ln = ln*10 + int(ptr[i]-'0')
			i++
			cnt++
			if ln > 100000 {
				ln = 100000
			}
		}
		return !(cnt > 5 || ln > 1024)
	}
	switch typeFormats[typ] {
	case fmtQuad, fmtNum:
		quad := typeFormats[typ] == fmtQuad
		h := 0
		if !quad {
			switch typ {
			case typeByte:
				h = 2
			case typeShort, typeBeshort, typeLeshort:
				h = 1
			}
		}
		for i < len(ptr) && strings.IndexByte("+-.#", ptr[i]) >= 0 {
			i++
		}
		if !checkLen() {
			return "too long", false
		}
		if at(ptr, i) == '.' {
			i++
		}
		if !checkLen() {
			return "too long", false
		}
		if quad {
			if at(ptr, i) != 'l' || at(ptr, i+1) != 'l' {
				return "not valid", false
			}
			i += 2
		}
		switch at(ptr, i) {
		case 'c':
			if h == 2 {
				return "", true
			}
			return "not valid", false
		case 'i', 'd', 'u', 'o', 'x', 'X':
			return "", true
		}
		return "not valid", false
	case fmtFloat, fmtDouble:
		if at(ptr, i) == '-' {
			i++
		}
		if at(ptr, i) == '.' {
			i++
		}
		if !checkLen() {
			return "too long", false
		}
		if at(ptr, i) == '.' {
			i++
		}
		if !checkLen() {
			return "too long", false
		}
		switch at(ptr, i) {
		case 'e', 'E', 'f', 'F', 'g', 'G':
			return "", true
		}
		return "not valid", false
	case fmtStr:
		if at(ptr, i) == '-' {
			i++
		}
		for cIsDigit(at(ptr, i)) {
			i++
		}
		if at(ptr, i) == '.' {
			i++
			for cIsDigit(at(ptr, i)) {
				i++
			}
		}
		if at(ptr, i) == 's' {
			return "", true
		}
		return "not valid", false
	}
	return "not valid", false
}
