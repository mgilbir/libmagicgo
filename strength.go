// Behaviour follows apprentice.c from file(1), Copyright (c) Ian F. Darwin and
// Christos Zoulas, distributed under the BSD license in magic/COPYING.

package magic

import (
	"bytes"
	"encoding/binary"
	"math"
	"sort"
	"unicode/utf8"
)

func nonmagic(str []byte) int {
	if i := bytes.IndexByte(str, 0); i >= 0 {
		str = str[:i]
	}
	rv := 0
	for p := 0; p < len(str); p++ {
		switch str[p] {
		case '\\':
			p++
			if p >= len(str) {
				p--
			}
			rv++
		case '?', '*', '.', '+', '^', '$':
		case '[':
			for p < len(str) && str[p] != ']' {
				p++
			}
			p--
		case '{':
			for p < len(str) && str[p] != '}' {
				p++
			}
			if p >= len(str) {
				p--
			}
		default:
			rv++
		}
	}
	if rv == 0 {
		return 1
	}
	return rv
}

const mult = 10

func strength1(m *entry) int {
	val := 2 * mult
	switch m.typ {
	case typeDefault:
		return 0
	case typeByte, typeShort, typeLeshort, typeBeshort, typeLong, typeLelong,
		typeBelong, typeMelong, typeDate, typeLedate, typeBedate, typeMedate,
		typeLdate, typeLeldate, typeBeldate, typeMeldate, typeFloat, typeBefloat,
		typeLefloat, typeQuad, typeBequad, typeLequad, typeQdate, typeLeqdate,
		typeBeqdate, typeQldate, typeLeqldate, typeBeqldate, typeQwdate,
		typeLeqwdate, typeBeqwdate, typeDouble, typeBedouble, typeLedouble,
		typeBevarint, typeLevarint, typeGUID, typeLeGUID, typeBeGUID, typeBeid3,
		typeLeid3, typeOffset, typeMsdosdate, typeBemsdosdate, typeLemsdosdate,
		typeMsdostime, typeBemsdostime, typeLemsdostime:
		val += typeSize(m.typ) * mult
	case typePstring, typeString, typeOctal:
		val += int(m.vallen) * mult
	case typeBestring16, typeLestring16:
		val += int(m.vallen) * mult / 2
	case typeSearch:
		if m.vallen != 0 {
			val += int(m.vallen) * max(mult/int(m.vallen), 1)
		}
	case typeRegex:
		v := nonmagic(m.str)
		val += v * max(mult/v, 1)
	case typeIndirect, typeName, typeUse, typeClear:
	case typeDer:
		val += mult
	}
	switch m.reln {
	case 'x', '!':
		val = 0
	case '=':
		val += mult
	case '>', '<':
		val -= 2 * mult
	case '^', '&':
		val -= mult
	}
	return val
}

// strength returns the sort weight of a top-level entry.
func strength(m *entry) int {
	val := strength1(m)
	switch m.factorOp {
	case '+':
		val += int(m.factor)
	case '-':
		val -= int(m.factor)
	case '*':
		val *= int(m.factor)
	case '/':
		val /= int(m.factor)
	}
	if val <= 0 {
		val = 1
	}
	if m.desc == "" {
		val++
	}
	return val
}

// sortKey reproduces the in-memory layout of upstream's struct magic on a
// little-endian host, with the line number cleared. Upstream breaks ties
// between entries of equal strength with memcmp over that structure, so we
// need the same bytes to get the same order.
func sortKey(m *entry) []byte {
	b := make([]byte, 432)
	binary.LittleEndian.PutUint16(b[0:], m.flag)
	b[2] = m.contLevel
	b[3] = m.factor
	b[4] = m.reln
	b[5] = m.vallen
	b[6] = m.typ
	b[7] = m.inType
	b[8] = m.inOp
	b[9] = m.maskOp
	b[10] = m.cond
	b[11] = m.factorOp
	binary.LittleEndian.PutUint32(b[12:], uint32(m.offset))
	binary.LittleEndian.PutUint32(b[16:], uint32(m.inOffset))
	// b[20:24] lineno, zeroed for comparison
	binary.LittleEndian.PutUint64(b[24:], m.u)
	v := b[32:160]
	switch {
	case m.str != nil || isStringType(m.typ) || m.typ == typeDer:
		copy(v, m.str)
	case m.typ == typeFloat || m.typ == typeBefloat || m.typ == typeLefloat:
		binary.LittleEndian.PutUint32(v, math.Float32bits(m.f))
	case m.typ == typeDouble || m.typ == typeBedouble || m.typ == typeLedouble:
		binary.LittleEndian.PutUint64(v, math.Float64bits(m.d))
	case m.typ == typeGUID || m.typ == typeLeGUID || m.typ == typeBeGUID:
		copy(v, m.guid[:])
	default:
		binary.LittleEndian.PutUint64(v, m.q)
	}
	d := b[160:224]
	if m.desc == "" {
		// Upstream tucks the magic file name after the empty description.
		copy(d[1:63], m.file)
	} else {
		copy(d, m.desc)
	}
	copy(b[224:303], m.mime)
	copy(b[304:312], m.apple)
	copy(b[312:432], m.ext)
	return b
}

// setTestType marks the top-level entry m as a text and/or binary test
// (set_test_type()).
//
// Only the top-level line decides. Upstream's set_text_binary() looks as if
// it also visited continuation lines, but it walks top-level entries, so its
// loop body runs exactly once per entry. Continuations must not take part:
// a numeric continuation under a text search would turn the entry into a
// binary test as well, and the entry would then match in both passes.
func setTestType(m *entry) {
	mstart := m
	switch m.typ {
	case typeByte, typeShort, typeLong, typeDate, typeBeshort, typeBelong,
		typeBedate, typeLeshort, typeLelong, typeLedate, typeLdate, typeBeldate,
		typeLeldate, typeMedate, typeMeldate, typeMelong, typeQuad, typeLequad,
		typeBequad, typeQdate, typeLeqdate, typeBeqdate, typeQldate,
		typeLeqldate, typeBeqldate, typeQwdate, typeLeqwdate, typeBeqwdate,
		typeFloat, typeBefloat, typeLefloat, typeDouble, typeBedouble,
		typeLedouble, typeBevarint, typeLevarint, typeDer, typeGUID, typeLeGUID,
		typeBeGUID, typeOffset, typeMsdosdate, typeBemsdosdate, typeLemsdosdate,
		typeMsdostime, typeBemsdostime, typeLemsdostime, typeOctal:
		mstart.flag |= flagBinTest
	case typeString, typePstring, typeBestring16, typeLestring16, typeRegex,
		typeSearch:
		if mstart.strFlags()&strBinTest != 0 {
			mstart.flag |= flagBinTest
		}
		if mstart.strFlags()&strTextTest != 0 {
			mstart.flag |= flagTextTest
		}
		if mstart.flag&(flagTextTest|flagBinTest) != 0 {
			break
		}
		if m.typ != typeRegex && m.typ != typeSearch {
			mstart.flag |= flagBinTest
			break
		}
		if looksUTF8Pattern(m.str) {
			mstart.flag |= flagTextTest
		} else {
			mstart.flag |= flagBinTest
		}
	}
}

// looksUTF8Pattern reports whether file_looks_utf8 would return > 0 for the
// pattern: valid UTF-8 consisting of text characters.
func looksUTF8Pattern(s []byte) bool {
	r, _ := looksUTF8(s, nil)
	return r > 0
}

// finalize sorts the entries of a parsed set and flattens them.
func finalize(entries []*magicEntry) []*entry {
	for _, me := range entries {
		setTestType(me.mp[0])
	}
	type keyed struct {
		me       *magicEntry
		strength int
		key      []byte
	}
	ks := make([]keyed, len(entries))
	for i, me := range entries {
		ks[i] = keyed{me, strength(me.mp[0]), sortKey(me.mp[0])}
	}
	sort.SliceStable(ks, func(i, j int) bool {
		a, b := ks[i], ks[j]
		if a.strength != b.strength {
			return a.strength > b.strength
		}
		if c := bytes.Compare(a.key, b.key); c != 0 {
			return c > 0
		}
		return a.me.mp[0].lineno < b.me.mp[0].lineno
	})
	var out []*entry
	for _, k := range ks {
		out = append(out, k.me.mp...)
	}
	return out
}

var _ = utf8.RuneError
