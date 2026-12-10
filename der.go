// DER (ASN.1 Distinguished Encoding Rules) support for the "der" magic type.
//
// Go port of der.c from file(1), Copyright (c) 2016 Christos Zoulas,
// distributed under the BSD license reproduced in magic/COPYING.

package magic

import (
	"fmt"
	"strings"
)

const derBad = ^uint32(0)

var derTagNames = []string{
	"eoc", "bool", "int", "bit_str", "octet_str",
	"null", "obj_id", "obj_desc", "ext", "real",
	"enum", "embed", "utf8_str", "rel_oid", "time",
	"res2", "seq", "set", "num_str", "prt_str",
	"t61_str", "vid_str", "ia5_str", "utc_time", "gen_time",
	"gr_str", "vis_str", "gen_str", "univ_str", "char_str",
	"bmp_str", "date", "tod", "datetime", "duration",
	"oid-iri", "rel-oid-iri",
}

const (
	derTagUTF8String      = 0x0c
	derTagPrintableString = 0x13
	derTagIA5String       = 0x16
	derTagUTCTime         = 0x17
	derTagLast            = 0x25
)

func derGetTag(c []byte, p *int, l int) uint32 {
	if c == nil || *p >= l || *p >= len(c) {
		return derBad
	}
	tag := uint32(c[*p] & 0x1f)
	*p++
	if tag != 0x1f {
		return tag
	}
	if *p >= l || *p >= len(c) {
		return derBad
	}
	for c[*p] >= 0x80 {
		tag = tag*128 + uint32(c[*p]) - 0x80
		*p++
		if *p >= l || *p >= len(c) {
			return derBad
		}
	}
	return tag
}

func derGetLength(c []byte, p *int, l int) uint32 {
	if *p >= l || *p >= len(c) {
		return derBad
	}
	oneByte := c[*p]&0x80 == 0
	digits := int(c[*p] & 0x7f)
	*p++
	if *p+digits >= l || *p+digits > len(c) {
		return derBad
	}
	if oneByte {
		return uint32(digits)
	}
	// The length accumulates in a 64-bit size_t upstream and is not
	// checked while it does, so bytes shifted out at the top are lost.
	// 64 bits are used on every platform to keep the result the same.
	var n uint64
	for i := 0; i < digits; i++ {
		n = n<<8 | uint64(c[*p])
		*p++
	}
	if n > uint64(^uint32(0))-uint64(*p) || uint64(*p)+n > uint64(l) {
		return derBad
	}
	return uint32(n)
}

func derTag(tag uint32) string {
	if tag < derTagLast {
		return derTagNames[tag]
	}
	return fmt.Sprintf("%#x", tag)
}

// derData renders the value of a DER element like der_data() into a
// 128-byte buffer.
func derData(tag uint32, d []byte) string {
	const blen = 128
	switch tag {
	case derTagPrintableString, derTagUTF8String, derTagIA5String:
		s := cstr(d)
		if len(s) > blen-1 {
			s = s[:blen-1]
		}
		return string(s)
	case derTagUTCTime:
		if len(d) >= 12 {
			s := fmt.Sprintf("20%c%c-%c%c-%c%c %c%c:%c%c:%c%c GMT",
				d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11])
			return string(cstr([]byte(s)))
		}
	}
	var b strings.Builder
	for i := range d {
		if z := i << 1; z < blen-2 {
			fmt.Fprintf(&b, "%.2x", d[i])
		}
	}
	return b.String()
}

func (ms *matchState) derOffs(m *entry, nbytes int) int {
	b := ms.search.s
	l := ms.search.sLen
	if l == 0 {
		l = nbytes
	}
	offs := 0
	if derGetTag(b, &offs, l) == derBad {
		return -1
	}
	tlen := derGetLength(b, &offs, l)
	if tlen == derBad {
		return -1
	}
	offs += int(ms.offset) + int(m.offset)
	if m.contLevel != 0 {
		if offs+int(tlen) > nbytes {
			return -1
		}
		ms.li[m.contLevel-1].off = int32(offs + int(tlen))
	}
	return int(int32(offs))
}

func (ms *matchState) derCmp(m *entry) int {
	b := ms.search.s
	s := string(cstr(m.str))
	offs, l := 0, ms.search.sLen
	tag := derGetTag(b, &offs, l)
	if tag == derBad {
		return -1
	}
	tlen := derGetLength(b, &offs, l)
	if tlen == derBad {
		return -1
	}
	name := derTag(tag)
	if !strings.HasPrefix(s, name) {
		return 0
	}
	s = s[len(name):]
	for {
		switch {
		case s == "":
			return 1
		case s[0] == '=':
			s = s[1:]
			end := offs + int(tlen)
			if end > len(b) {
				end = len(b)
			}
			buf := derData(tag, b[offs:end])
			if buf != s && s != "x" {
				return 0
			}
			for i := range ms.val {
				ms.val[i] = 0
			}
			copy(ms.val[:len(ms.val)-1], buf)
			return 1
		case cIsDigit(s[0]):
			n := 0
			for s != "" && cIsDigit(s[0]) {
				n = n*10 + int(s[0]-'0')
				s = s[1:]
			}
			if uint32(n) != tlen {
				return 0
			}
		default:
			return 0
		}
	}
}
