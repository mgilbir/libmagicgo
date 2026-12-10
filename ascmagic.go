// Behaviour follows ascmagic.c from file(1), Copyright (c) Ian F. Darwin and
// Christos Zoulas, distributed under the BSD license in magic/COPYING.

package magic

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxLineLen = 300

func trimNULs(buf []byte) int {
	n := len(buf)
	for n > 1 && buf[n-1] == 0 {
		n--
	}
	return n
}

// ascmagic describes text files (file_ascmagic()).
func (ms *matchState) ascmagic(b *buffer, text bool) int {
	n := trimNULs(b.fbuf)
	// Avoid trimming at an odd byte if the original buffer was evenly
	// sized; this avoids losing the last character of UTF-16 LE text.
	if n&1 == 1 && len(b.fbuf)&1 == 0 {
		n++
	}
	bb := *b
	bb.fbuf = b.fbuf[:n]
	enc := detectEncoding(bb.fbuf)
	if !enc.looksText {
		return 0
	}
	return ms.ascmagicWithEncoding(&bb, enc.ubuf, enc.code, enc.ftype, text)
}

func encodeUTF8(u []rune) ([]byte, bool) {
	out := make([]byte, 0, len(u))
	for _, c := range u {
		uc := uint32(c)
		switch {
		case uc <= 0x7f:
			out = append(out, byte(uc))
		case uc <= 0x7ff:
			out = append(out, byte(uc>>6)+0xc0, byte(uc&0x3f)+0x80)
		case uc <= 0xffff:
			out = append(out, byte(uc>>12)+0xe0, byte((uc>>6)&0x3f)+0x80, byte(uc&0x3f)+0x80)
		case uc <= 0x1fffff:
			out = append(out, byte(uc>>18)+0xf0, byte((uc>>12)&0x3f)+0x80,
				byte((uc>>6)&0x3f)+0x80, byte(uc&0x3f)+0x80)
		case uc <= 0x3ffffff:
			out = append(out, byte(uc>>24)+0xf8, byte((uc>>18)&0x3f)+0x80,
				byte((uc>>12)&0x3f)+0x80, byte((uc>>6)&0x3f)+0x80, byte(uc&0x3f)+0x80)
		case uc <= 0x7fffffff:
			out = append(out, byte(uc>>30)+0xfc, byte((uc>>24)&0x3f)+0x80,
				byte((uc>>18)&0x3f)+0x80, byte((uc>>12)&0x3f)+0x80,
				byte((uc>>6)&0x3f)+0x80, byte(uc&0x3f)+0x80)
		default:
			return nil, false
		}
	}
	return out, true
}

var (
	textEndRe     = regexp.MustCompile(` text$`)
	textExecEndRe = regexp.MustCompile(` text executable$`)
)

// replaceOut replaces matches of re in the output with rep, returning the
// number of replacements (file_replace()).
func (ms *matchState) replaceOut(re *regexp.Regexp, rep string) int {
	n := 0
	for {
		loc := re.FindIndex(ms.out)
		if loc == nil {
			return n
		}
		rest := string(ms.out[loc[1]:])
		ms.out = append(ms.out[:loc[0]:loc[0]], rep...)
		ms.out = append(ms.out, rest...)
		n++
	}
}

func (ms *matchState) ascmagicWithEncoding(b *buffer, ubuf []rune, code, ftype string, text bool) int {
	buf := b.fbuf
	nbytes := trimNULs(buf)
	mime := ms.flags & Mime
	needSeparator := false
	if nbytes <= 1 {
		return 0
	}
	rv := -1
	if len(ubuf) > 0 && ms.flags&NoCheckSoft == 0 {
		u8, ok := encodeUTF8(ubuf)
		if !ok {
			return 0
		}
		bb := &buffer{fbuf: u8, hasFile: b.hasFile, regular: b.regular,
			size: int64(len(u8)), mode: b.mode}
		rv = ms.softmagic(bb, flagTextTest, text)
		if rv == 0 {
			rv = -1
		} else {
			needSeparator = true
		}
		if ms.flags&(Apple|Extension) != 0 {
			if rv == -1 {
				return 0
			}
			return 1
		}
	}
	if ms.flags&(Apple|Extension) != 0 {
		return 0
	}

	var nCRLF, nLF, nCR, nNEL int
	seenCR := false
	hasEscapes, hasBackspace := false, false
	lastLineEnd := -1
	hasLongLines := 0
	for i, c := range ubuf {
		if c == '\n' {
			if seenCR {
				nCRLF++
			} else {
				nLF++
			}
			lastLineEnd = i
		} else if seenCR {
			nCR++
		}
		seenCR = c == '\r'
		if seenCR {
			lastLineEnd = i
		}
		if c == 0x85 {
			nNEL++
			lastLineEnd = i
		}
		if i > lastLineEnd+maxLineLen {
			if ll := i - lastLineEnd; ll > hasLongLines {
				hasLongLines = ll
			}
		}
		if c == '\033' {
			hasEscapes = true
		}
		if c == '\b' {
			hasBackspace = true
		}
	}
	if seenCR && nCR == 0 && nCRLF == 0 {
		nCR++
	}
	if ftype == "binary" {
		return 0
	}
	length := len(ms.out)
	if mime != 0 {
		if mime&MimeType != 0 {
			if length > 0 {
				if ms.flags&Continue == 0 {
					return 1
				}
				if needSeparator {
					ms.separator()
				}
			}
			ms.printf("text/plain")
		}
		return 1
	}
	executable := false
	if length > 0 {
		if ms.replaceOut(textEndRe, ", ") == 0 {
			if ms.replaceOut(textExecEndRe, ", ") == 0 {
				ms.printf(", ")
			} else {
				executable = true
			}
		}
	}
	ms.printf(code)
	ms.printf(" " + ftype)
	if executable {
		ms.printf(" executable")
	}
	if hasLongLines > 0 {
		ms.printf(fmt.Sprintf(", with very long lines (%d)", hasLongLines))
	}
	if (nCRLF == 0 && nCR == 0 && nNEL == 0 && nLF == 0) || nCRLF != 0 || nCR != 0 || nNEL != 0 {
		ms.printf(", with")
		if nCRLF == 0 && nCR == 0 && nNEL == 0 && nLF == 0 {
			ms.printf(" no")
		} else {
			if nCRLF != 0 {
				ms.printf(" CRLF")
				if nCR != 0 || nLF != 0 || nNEL != 0 {
					ms.printf(",")
				}
			}
			if nCR != 0 {
				ms.printf(" CR")
				if nLF != 0 || nNEL != 0 {
					ms.printf(",")
				}
			}
			if nLF != 0 {
				ms.printf(" LF")
				if nNEL != 0 {
					ms.printf(",")
				}
			}
			if nNEL != 0 {
				ms.printf(" NEL")
			}
		}
		ms.printf(" line terminators")
	}
	if hasEscapes {
		ms.printf(", with escape sequences")
	}
	if hasBackspace {
		ms.printf(", with overstriking")
	}
	return 1
}

// escapeOutput escapes unprintable characters as \ooo, like
// file_getbuffer() in a UTF-8 locale: valid UTF-8 is decoded and printable
// characters are kept; otherwise it falls back to byte-wise ASCII.
func escapeOutput(out []byte) string {
	if i := bytes.IndexByte(out, 0); i >= 0 {
		out = out[:i]
	}
	var b strings.Builder
	octal := func(c byte) {
		b.WriteByte('\\')
		b.WriteByte('0' + (c>>6)&3)
		b.WriteByte('0' + (c>>3)&7)
		b.WriteByte('0' + c&7)
	}
	if utf8.Valid(out) {
		for i := 0; i < len(out); {
			r, size := utf8.DecodeRune(out[i:])
			if unicode.IsPrint(r) {
				b.Write(out[i : i+size])
			} else {
				for k := 0; k < size; k++ {
					octal(out[i+k])
				}
			}
			i += size
		}
		return b.String()
	}
	for _, c := range out {
		if cIsPrint(c) {
			b.WriteByte(c)
		} else {
			octal(c)
		}
	}
	return b.String()
}
