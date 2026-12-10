// Go port of is_json.c from file(1).
// Copyright (c) Ian F. Darwin and Christos Zoulas.
// Distributed under the BSD license reproduced in magic/COPYING.

package magic

// Parse JSON object serialization format (RFC-7159).

const (
	jsonArray = iota
	jsonConstant
	jsonNumber
	jsonObject
	jsonString
	jsonArrayN
	jsonMax
)

func jsonIsSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t'
}

func jsonIsDigit(c byte) bool { return c >= '0' && c <= '9' }

func jsonIsXDigit(c byte) bool {
	return jsonIsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// jsonParser holds the buffer; positions are indices into buf, ue is len(buf).
type jsonParser struct {
	buf []byte
	st  [jsonMax]int
}

func (p *jsonParser) skipSpace(uc int) int {
	for uc < len(p.buf) && jsonIsSpace(p.buf[uc]) {
		uc++
	}
	return uc
}

func (p *jsonParser) parseString(ucp *int) bool {
	uc := *ucp
	ue := len(p.buf)
	for uc < ue {
		c := p.buf[uc]
		uc++
		switch c {
		case 0:
			*ucp = uc
			return false
		case '\\':
			if uc == ue {
				*ucp = uc
				return false
			}
			c = p.buf[uc]
			uc++
			switch c {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				continue
			case 'u':
				if ue-uc < 4 {
					*ucp = ue
					return false
				}
				for i := 0; i < 4; i++ {
					c = p.buf[uc]
					uc++
					if !jsonIsXDigit(c) {
						*ucp = uc
						return false
					}
				}
				continue
			default:
				*ucp = uc
				return false
			}
		case '"':
			*ucp = uc
			return true
		}
	}
	*ucp = uc
	return false
}

func (p *jsonParser) parseArray(ucp *int, lvl int) bool {
	uc := *ucp
	ue := len(p.buf)
	for uc < ue {
		uc = p.skipSpace(uc)
		if uc == ue {
			break
		}
		if p.buf[uc] != ']' {
			if p.parse(&uc, lvl+1) == 0 {
				break
			}
			if uc == ue {
				break
			}
			if p.buf[uc] == ',' {
				uc++
				continue
			}
			if p.buf[uc] != ']' {
				break
			}
		}
		p.st[jsonArrayN]++
		*ucp = uc + 1
		return true
	}
	*ucp = uc
	return false
}

func (p *jsonParser) parseObject(ucp *int, lvl int) bool {
	uc := *ucp
	ue := len(p.buf)
	for uc < ue {
		uc = p.skipSpace(uc)
		if uc == ue {
			break
		}
		if p.buf[uc] == '}' {
			*ucp = uc + 1
			return true
		}
		c := p.buf[uc]
		uc++
		if c != '"' {
			break
		}
		if !p.parseString(&uc) {
			break
		}
		uc = p.skipSpace(uc)
		if uc == ue {
			break
		}
		c = p.buf[uc]
		uc++
		if c != ':' {
			break
		}
		if p.parse(&uc, lvl+1) == 0 {
			break
		}
		if uc == ue {
			break
		}
		c = p.buf[uc]
		uc++
		switch c {
		case ',':
			continue
		case '}':
			*ucp = uc
			return true
		default:
			*ucp = uc - 1
			return false
		}
	}
	*ucp = uc
	return false
}

func (p *jsonParser) parseNumber(ucp *int) bool {
	uc := *ucp
	ue := len(p.buf)
	got := false
	if uc == ue {
		return false
	}
	if p.buf[uc] == '-' {
		uc++
	}
	for ; uc < ue && jsonIsDigit(p.buf[uc]); uc++ {
		got = true
	}
	if uc == ue {
		goto out
	}
	if p.buf[uc] == '.' {
		uc++
	}
	for ; uc < ue && jsonIsDigit(p.buf[uc]); uc++ {
		got = true
	}
	if uc == ue {
		goto out
	}
	if got && (p.buf[uc] == 'e' || p.buf[uc] == 'E') {
		uc++
		got = false
		if uc == ue {
			goto out
		}
		if p.buf[uc] == '+' || p.buf[uc] == '-' {
			uc++
		}
		for ; uc < ue && jsonIsDigit(p.buf[uc]); uc++ {
			got = true
		}
	}
out:
	*ucp = uc
	return got
}

// parseConst checks the rest of str (whose first byte has already been
// consumed). Like upstream, a constant truncated by the end of the buffer
// is accepted.
func (p *jsonParser) parseConst(ucp *int, str string) bool {
	uc := *ucp
	ue := len(p.buf)
	*ucp += len(str) - 1
	if *ucp > ue {
		*ucp = ue
	}
	for i := 1; uc < ue && i < len(str); i++ {
		c := p.buf[uc]
		uc++
		if c != str[i] {
			return false
		}
	}
	return true
}

func (p *jsonParser) parse(ucp *int, lvl int) int {
	ue := len(p.buf)
	rv := false
	uc := p.skipSpace(*ucp)
	ouc := uc
	if uc != ue {
		// Avoid recursion
		if lvl > 500 {
			return 0
		}
		var t int
		c := p.buf[uc]
		uc++
		switch c {
		case '"':
			rv = p.parseString(&uc)
			t = jsonString
		case '[':
			rv = p.parseArray(&uc, lvl+1)
			t = jsonArray
		case '{':
			rv = p.parseObject(&uc, lvl+1)
			t = jsonObject
		case 't':
			rv = p.parseConst(&uc, "true")
			t = jsonConstant
		case 'f':
			rv = p.parseConst(&uc, "false")
			t = jsonConstant
		case 'n':
			rv = p.parseConst(&uc, "null")
			t = jsonConstant
		default:
			uc--
			rv = p.parseNumber(&uc)
			t = jsonNumber
		}
		if rv {
			p.st[t]++
		}
		uc = p.skipSpace(uc)
	}
	*ucp = uc
	if lvl == 0 {
		if !rv {
			return 0
		}
		structured := p.st[jsonArrayN] != 0 || p.st[jsonObject] != 0
		if uc == ue {
			if structured {
				return 1
			}
			return 0
		}
		if p.buf[ouc] == p.buf[uc] && p.parse(&uc, 1) != 0 {
			if p.st[jsonArrayN] != 0 || p.st[jsonObject] != 0 {
				return 2
			}
		}
		return 0
	}
	if rv {
		return 1
	}
	return 0
}

// jsonParse returns 0 if buf is not JSON, 1 for JSON and 2 for
// newline-delimited JSON.
func jsonParse(buf []byte) int {
	p := jsonParser{buf: buf}
	uc := 0
	return p.parse(&uc, 0)
}

// isJSON is file_is_json().
func (ms *matchState) isJSON(buf []byte) int {
	mime := ms.flags & Mime
	if ms.flags&(Apple|Extension) != 0 {
		return 0
	}
	jt := jsonParse(buf)
	if jt == 0 {
		return 0
	}
	if mime == MimeEncoding {
		return 1
	}
	if mime != 0 {
		if jt == 1 {
			ms.printf("application/json")
		} else {
			ms.printf("application/x-ndjson")
		}
	} else if jt == 1 {
		ms.printf("JSON text data")
	} else {
		ms.printf("New Line Delimited JSON text data")
	}
	if ms.outErr {
		return -1
	}
	return 1
}
