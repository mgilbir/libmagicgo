// Behaviour follows encoding.c from file(1), Copyright (c) Ian F. Darwin and
// Christos Zoulas, distributed under the BSD license in magic/COPYING.

package magic

// Character encoding detection, following the classification used by
// file(1): every byte value is either never found in text (F), found in
// plain ASCII text (T), in ISO-8859 text (I) or in non-ISO extended ASCII
// text (X).

const (
	tcF = 0
	tcT = 1
	tcI = 2
	tcX = 3
)

var textChars = func() [256]uint8 {
	var t [256]uint8
	// 0x00-0x1f: BEL BS HT LF VT FF CR SO SI, SUB, ESC are text.
	for _, c := range []byte{7, 8, 9, 10, 11, 12, 13, 14, 15, 0x1a, 0x1b} {
		t[c] = tcT
	}
	for c := 0x20; c < 0x7f; c++ {
		t[c] = tcT
	}
	for c := 0x80; c < 0xa0; c++ {
		t[c] = tcX
	}
	t[0x85] = tcT // NEL
	for c := 0xa0; c <= 0xff; c++ {
		t[c] = tcI
	}
	return t
}()

func looksClass(buf []byte, ok func(t uint8) bool) ([]rune, bool) {
	u := make([]rune, 0, len(buf))
	for _, c := range buf {
		if !ok(textChars[c]) {
			return nil, false
		}
		u = append(u, rune(c))
	}
	return u, true
}

func looksASCII(buf []byte) ([]rune, bool) {
	return looksClass(buf, func(t uint8) bool { return t == tcT })
}

func looksLatin1(buf []byte) ([]rune, bool) {
	return looksClass(buf, func(t uint8) bool { return t == tcT || t == tcI })
}

func looksExtended(buf []byte) ([]rune, bool) {
	return looksClass(buf, func(t uint8) bool { return t != tcF })
}

var utf8First = func() [256]uint8 {
	const (
		xx = 0xF1
		as = 0xF0
		s1 = 0x02
		s2 = 0x13
		s3 = 0x03
		s4 = 0x23
		s5 = 0x34
		s6 = 0x04
		s7 = 0x44
	)
	var f [256]uint8
	for i := 0; i < 0x80; i++ {
		f[i] = as
	}
	for i := 0x80; i < 0xc2; i++ {
		f[i] = xx
	}
	for i := 0xc2; i < 0xe0; i++ {
		f[i] = s1
	}
	f[0xe0] = s2
	for i := 0xe1; i < 0xf0; i++ {
		f[i] = s3
	}
	f[0xed] = s4
	f[0xf0] = s5
	f[0xf1], f[0xf2], f[0xf3] = s6, s6, s6
	f[0xf4] = s7
	for i := 0xf5; i <= 0xff; i++ {
		f[i] = xx
	}
	return f
}()

var utf8Accept = [16][2]byte{
	{0x80, 0xBF},
	{0xA0, 0xBF},
	{0x80, 0x9F},
	{0x90, 0xBF},
	{0x80, 0x8F},
}

// looksUTF8 decides whether buf looks like UTF-8. It returns -1 for invalid
// UTF-8, 0 if it uses odd control characters, 1 for 7-bit text and 2 for
// UTF-8 text with valid high-bit sequences. When u is non-nil the decoded
// characters are appended to it.
func looksUTF8(buf []byte, u *[]rune) (int, []rune) {
	gotone, ctrl := false, false
	var out []rune
	if u != nil {
		out = (*u)[:0]
	}
	for i := 0; i < len(buf); i++ {
		b := buf[i]
		if b&0x80 == 0 {
			if textChars[b] != tcT {
				ctrl = true
			}
			if u != nil {
				out = append(out, rune(b))
			}
			continue
		}
		if b&0x40 == 0 {
			return -1, out
		}
		x := utf8First[b]
		if x == 0xF1 {
			return -1, out
		}
		ar := utf8Accept[x>>4]
		var c rune
		var following int
		switch {
		case b&0x20 == 0:
			c, following = rune(b&0x1f), 1
		case b&0x10 == 0:
			c, following = rune(b&0x0f), 2
		case b&0x08 == 0:
			c, following = rune(b&0x07), 3
		case b&0x04 == 0:
			c, following = rune(b&0x03), 4
		case b&0x02 == 0:
			c, following = rune(b&0x01), 5
		default:
			return -1, out
		}
		for n := 0; n < following; n++ {
			i++
			if i >= len(buf) {
				goto done
			}
			if n == 0 && (buf[i] < ar[0] || buf[i] > ar[1]) {
				return -1, out
			}
			if buf[i]&0x80 == 0 || buf[i]&0x40 != 0 {
				return -1, out
			}
			c = c<<6 + rune(buf[i]&0x3f)
		}
		if u != nil {
			out = append(out, c)
		}
		gotone = true
	}
done:
	if u != nil {
		*u = out
	}
	if ctrl {
		return 0, out
	}
	if gotone {
		return 2, out
	}
	return 1, out
}

func looksUTF8WithBOM(buf []byte, u *[]rune) int {
	if len(buf) > 3 && buf[0] == 0xef && buf[1] == 0xbb && buf[2] == 0xbf {
		r, _ := looksUTF8(buf[3:], u)
		return r
	}
	return -1
}

func looksUTF7(buf []byte) int {
	if len(buf) > 4 && buf[0] == '+' && buf[1] == '/' && buf[2] == 'v' {
		switch buf[3] {
		case '8', '9', '+', '/':
			return 1
		}
	}
	return -1
}

func notText(c rune) bool {
	return c < 128 && textChars[c] != tcT && c != 0
}

func looksUCS16(bf []byte) ([]rune, int) {
	if len(bf) < 2 {
		return nil, 0
	}
	var bigend bool
	switch {
	case bf[0] == 0xff && bf[1] == 0xfe:
		bigend = false
	case bf[0] == 0xfe && bf[1] == 0xff:
		bigend = true
	default:
		return nil, 0
	}
	var u []rune
	var hi uint32
	for i := 2; i+1 < len(bf); i += 2 {
		var uc uint32
		if bigend {
			uc = uint32(bf[i+1]) | uint32(bf[i])<<8
		} else {
			uc = uint32(bf[i]) | uint32(bf[i+1])<<8
		}
		if uc == 0xfffe || uc == 0xffff || (uc >= 0xfdd0 && uc <= 0xfdef) {
			return nil, 0
		}
		if hi != 0 {
			if !(uc >= 0xdc00 && uc <= 0xdfff) {
				return nil, 0
			}
			uc = 0x10000 + 0x400*(hi-1) + (uc - 0xdc00)
			hi = 0
		} else if uc >= 0xd800 && uc <= 0xdbff {
			hi = uc - 0xd800 + 1
			continue
		} else if uc >= 0xdc00 && uc <= 0xdfff {
			return nil, 0
		}
		if notText(rune(uc)) {
			return nil, 0
		}
		u = append(u, rune(uc))
	}
	if hi != 0 {
		return nil, 0
	}
	if bigend {
		return u, 2
	}
	return u, 1
}

func looksUCS32(bf []byte) ([]rune, int) {
	if len(bf) < 4 {
		return nil, 0
	}
	var bigend bool
	switch {
	case bf[0] == 0xff && bf[1] == 0xfe && bf[2] == 0 && bf[3] == 0:
		bigend = false
	case bf[0] == 0 && bf[1] == 0 && bf[2] == 0xfe && bf[3] == 0xff:
		bigend = true
	default:
		return nil, 0
	}
	var u []rune
	for i := 4; i+3 < len(bf); i += 4 {
		var uc uint32
		if bigend {
			uc = uint32(bf[i+3]) | uint32(bf[i+2])<<8 | uint32(bf[i+1])<<16 | uint32(bf[i])<<24
		} else {
			uc = uint32(bf[i]) | uint32(bf[i+1])<<8 | uint32(bf[i+2])<<16 | uint32(bf[i+3])<<24
		}
		u = append(u, rune(uc))
		if uc == 0xfffe || (uc >= 0xd800 && uc <= 0xdfff) || (uc < 128 && notText(rune(uc))) {
			return nil, 0
		}
	}
	if bigend {
		return u, 2
	}
	return u, 1
}

var ebcdicToASCII = [256]byte{
	0, 1, 2, 3, 156, 9, 134, 127, 151, 141, 142, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 157, 133, 8, 135, 24, 25, 146, 143, 28, 29, 30, 31,
	128, 129, 130, 131, 132, 10, 23, 27, 136, 137, 138, 139, 140, 5, 6, 7,
	144, 145, 22, 147, 148, 149, 150, 4, 152, 153, 154, 155, 20, 21, 158, 26,
	' ', 160, 161, 162, 163, 164, 165, 166, 167, 168, 213, '.', '<', '(', '+', '|',
	'&', 169, 170, 171, 172, 173, 174, 175, 176, 177, '!', '$', '*', ')', ';', '~',
	'-', '/', 178, 179, 180, 181, 182, 183, 184, 185, 203, ',', '%', '_', '>', '?',
	186, 187, 188, 189, 190, 191, 192, 193, 194, '`', ':', '#', '@', '\'', '=', '"',
	195, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 196, 197, 198, 199, 200, 201,
	202, 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', '^', 204, 205, 206, 207, 208,
	209, 229, 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 210, 211, 212, '[', 214, 215,
	216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, ']', 230, 231,
	'{', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 232, 233, 234, 235, 236, 237,
	'}', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 238, 239, 240, 241, 242, 243,
	'\\', 159, 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 244, 245, 246, 247, 248, 249,
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 250, 251, 252, 253, 254, 255,
}

// encodingResult is the outcome of encoding detection.
type encodingResult struct {
	looksText bool
	code      string // human readable encoding, e.g. "ASCII"
	codeMime  string // MIME charset, e.g. "us-ascii"
	ftype     string // "text" or "binary"
	ubuf      []rune // decoded characters
}

const encodingMax = 64 * 1024

// detectEncoding tries to determine the character encoding of buf.
func detectEncoding(buf []byte) encodingResult {
	r := encodingResult{looksText: true, code: "unknown", codeMime: "binary", ftype: "text"}
	if buf == nil {
		r.looksText = false
		return r
	}
	if len(buf) > encodingMax {
		buf = buf[:encodingMax]
	}
	if u, ok := looksASCII(buf); ok {
		if looksUTF7(buf) > 0 {
			r.code, r.codeMime = "Unicode text, UTF-7", "utf-7"
			r.ubuf = nil
		} else {
			r.code, r.codeMime = "ASCII", "us-ascii"
			r.ubuf = u
		}
		return r
	}
	var u []rune
	if looksUTF8WithBOM(buf, &u) > 0 {
		r.code, r.codeMime, r.ubuf = "Unicode text, UTF-8 (with BOM)", "utf-8", u
		return r
	}
	if v, u := looksUTF8(buf, &u); v > 1 {
		r.code, r.codeMime, r.ubuf = "Unicode text, UTF-8", "utf-8", u
		return r
	}
	if u, t := looksUCS32(buf); t != 0 {
		if t == 1 {
			r.code, r.codeMime = "Unicode text, UTF-32, little-endian", "utf-32le"
		} else {
			r.code, r.codeMime = "Unicode text, UTF-32, big-endian", "utf-32be"
		}
		r.ubuf = u
		return r
	}
	if u, t := looksUCS16(buf); t != 0 {
		if t == 1 {
			r.code, r.codeMime = "Unicode text, UTF-16, little-endian", "utf-16le"
		} else {
			r.code, r.codeMime = "Unicode text, UTF-16, big-endian", "utf-16be"
		}
		r.ubuf = u
		return r
	}
	if u, ok := looksLatin1(buf); ok {
		r.code, r.codeMime, r.ubuf = "ISO-8859", "iso-8859-1", u
		return r
	}
	if u, ok := looksExtended(buf); ok {
		r.code, r.codeMime, r.ubuf = "Non-ISO extended-ASCII", "unknown-8bit", u
		return r
	}
	nbuf := make([]byte, len(buf))
	for i, c := range buf {
		nbuf[i] = ebcdicToASCII[c]
	}
	if u, ok := looksASCII(nbuf); ok {
		r.code, r.codeMime, r.ubuf = "EBCDIC", "ebcdic", u
		return r
	}
	if u, ok := looksLatin1(nbuf); ok {
		r.code, r.codeMime, r.ubuf = "International EBCDIC", "ebcdic", u
		return r
	}
	r.looksText = false
	r.ftype = "binary"
	return r
}
