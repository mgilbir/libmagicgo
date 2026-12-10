package magic

// Helpers that reproduce the behaviour of the C library functions the magic
// format is defined in terms of (C locale ctype, strtoul and friends).

func cIsSpace(c byte) bool {
	return c == ' ' || (c >= '\t' && c <= '\r')
}

func cIsDigit(c byte) bool { return c >= '0' && c <= '9' }

func cIsAlpha(c byte) bool { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }

func cIsAlnum(c byte) bool { return cIsAlpha(c) || cIsDigit(c) }

func cIsPrint(c byte) bool { return c >= 0x20 && c < 0x7f }

func cIsLower(c byte) bool { return c >= 'a' && c <= 'z' }

func cIsUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

func cToLower(c byte) byte {
	if cIsUpper(c) {
		return c + 'a' - 'A'
	}
	return c
}

func cToUpper(c byte) byte {
	if cIsLower(c) {
		return c - 'a' + 'A'
	}
	return c
}

// at returns s[i] or 0 past the end, emulating a NUL-terminated C string.
func at(s string, i int) byte {
	if i < len(s) && i >= 0 {
		return s[i]
	}
	return 0
}

func digitVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'Z':
		return int(c-'A') + 10
	}
	return 99
}

// cStrtoull mimics strtoull(s, &end, base). It returns the value, the number
// of bytes consumed (0 if no conversion was performed) and whether the value
// overflowed (errno == ERANGE).
func cStrtoull(s string, base int) (uint64, int, bool) {
	i := 0
	for i < len(s) && cIsSpace(s[i]) {
		i++
	}
	neg := false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		neg = s[i] == '-'
		i++
	}
	if (base == 0 || base == 16) && at(s, i) == '0' && (at(s, i+1)|0x20) == 'x' &&
		digitVal(at(s, i+2)) < 16 {
		i += 2
		base = 16
	} else if base == 0 {
		if at(s, i) == '0' {
			base = 8
		} else {
			base = 10
		}
	}
	start := i
	var v uint64
	overflow := false
	for i < len(s) {
		d := digitVal(s[i])
		if d >= base {
			break
		}
		if !overflow {
			nv := v*uint64(base) + uint64(d)
			if v > (^uint64(0)-uint64(d))/uint64(base) {
				overflow = true
			} else {
				v = nv
			}
		}
		i++
	}
	if i == start {
		return 0, 0, false
	}
	if overflow {
		return ^uint64(0), i, true
	}
	if neg {
		v = -v
	}
	return v, i, false
}

// cStrtol mimics strtol(3) on an LP64 system (64-bit long).
func cStrtol(s string, base int) (int64, int, bool) {
	i := 0
	for i < len(s) && cIsSpace(s[i]) {
		i++
	}
	neg := i < len(s) && s[i] == '-'
	u, n, ovf := cStrtoull(s, base)
	if n == 0 {
		return 0, 0, false
	}
	if ovf {
		if neg {
			return -1 << 63, n, true
		}
		return 1<<63 - 1, n, true
	}
	if neg {
		// u is already negated; check the magnitude.
		mag := -u
		if mag > 1<<63 {
			return -1 << 63, n, true
		}
		return int64(u), n, false
	}
	if u > 1<<63-1 {
		return 1<<63 - 1, n, true
	}
	return int64(u), n, false
}
