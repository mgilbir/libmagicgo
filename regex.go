package magic

import (
	"fmt"
	"regexp"
	"strings"
)

// compileRegex translates a POSIX extended regular expression, as used by
// regcomp(3) with REG_EXTENDED|REG_NEWLINE in the C locale, into an
// equivalent Go regular expression and compiles it with leftmost-longest
// semantics.
//
// The subject is matched as Latin-1 decoded text (see regexSubject), so every
// byte is one character, like in the C locale.
func compileRegex(pat string, icase bool) (*regexp.Regexp, error) {
	tr, err := translateERE(pat)
	if err != nil {
		return nil, err
	}
	flags := "(?m"
	if icase {
		flags += "i"
	}
	flags += ")"
	re, err := regexp.Compile(flags + tr)
	if err != nil {
		return nil, err
	}
	re.Longest()
	return re, nil
}

// latin1 returns the UTF-8 encoding of the Latin-1 character c.
func latin1(c byte) string {
	if c < 0x80 {
		return string(rune(c))
	}
	return string([]rune{rune(c)})
}

func quoteChar(c byte) string {
	if c < 0x80 && (cIsAlnum(c) || c == '_') {
		return string(rune(c))
	}
	if c < 0x20 || c >= 0x7f {
		return fmt.Sprintf(`\x{%x}`, c)
	}
	return `\` + string(rune(c))
}

func translateERE(pat string) (string, error) {
	var b strings.Builder
	// atomStart is true where a repetition operator would have no operand.
	atomStart := true
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		switch c {
		case '\\':
			i++
			if i >= len(pat) {
				return "", fmt.Errorf("trailing backslash")
			}
			e := pat[i]
			switch e {
			case '<', '>':
				b.WriteString(`\b`)
			case 'b', 'B', 'w', 'W', 's', 'S', 'd', 'D':
				b.WriteByte('\\')
				b.WriteByte(e)
			case 'n':
				b.WriteString(`\n`)
			case 't':
				b.WriteString(`\t`)
			case '1', '2', '3', '4', '5', '6', '7', '8', '9':
				return "", fmt.Errorf("back references are not supported")
			default:
				b.WriteString(quoteChar(e))
			}
			atomStart = false
		case '[':
			j, cls, err := translateBracket(pat, i)
			if err != nil {
				return "", err
			}
			b.WriteString(cls)
			i = j
			atomStart = false
		case '*', '+', '?':
			if atomStart {
				// A leading repetition operator is literal.
				b.WriteString(quoteChar(c))
				atomStart = false
				continue
			}
			b.WriteByte(c)
		case '{':
			// A valid interval expression is passed through; anything
			// else is a literal brace.
			if j := intervalEnd(pat, i); j > 0 && !atomStart {
				b.WriteString(pat[i : j+1])
				i = j
			} else {
				b.WriteString(`\{`)
				atomStart = false
			}
		case '(':
			b.WriteByte('(')
			atomStart = true
		case '|':
			b.WriteByte('|')
			atomStart = true
		case ')':
			b.WriteByte(')')
			atomStart = false
		case '^':
			b.WriteByte('^')
			atomStart = true
		case '$', '.':
			b.WriteByte(c)
			atomStart = false
		default:
			b.WriteString(quoteChar(c))
			atomStart = false
		}
	}
	return b.String(), nil
}

// intervalEnd returns the index of the closing brace of the interval
// expression starting at pat[i] == '{', or -1.
func intervalEnd(pat string, i int) int {
	j := i + 1
	start := j
	for j < len(pat) && cIsDigit(pat[j]) {
		j++
	}
	if j == start {
		return -1
	}
	if j < len(pat) && pat[j] == ',' {
		j++
		for j < len(pat) && cIsDigit(pat[j]) {
			j++
		}
	}
	if j < len(pat) && pat[j] == '}' {
		return j
	}
	return -1
}

// translateBracket translates the bracket expression starting at pat[i].
// It returns the index of the closing ']'.
func translateBracket(pat string, i int) (int, string, error) {
	var b strings.Builder
	b.WriteByte('[')
	j := i + 1
	negate := false
	if j < len(pat) && pat[j] == '^' {
		negate = true
		b.WriteByte('^')
		j++
	}
	first := true
	// readChar reads a single character (possibly a [.x.] or [=x=]
	// element) at pat[j]. It returns -1 for a [:class:].
	readChar := func() (int, string, error) {
		c := pat[j]
		if c == '[' && j+1 < len(pat) && (pat[j+1] == ':' || pat[j+1] == '.' || pat[j+1] == '=') {
			kind := pat[j+1]
			end := strings.Index(pat[j+2:], string(kind)+"]")
			if end < 0 {
				return 0, "", fmt.Errorf("unterminated character class")
			}
			name := pat[j+2 : j+2+end]
			j += 2 + end + 2
			if kind == ':' {
				return -1, "[:" + name + ":]", nil
			}
			if len(name) != 1 {
				return 0, "", fmt.Errorf("unsupported collating element")
			}
			return int(name[0]), "", nil
		}
		j++
		return int(c), "", nil
	}
	for {
		if j >= len(pat) {
			return 0, "", fmt.Errorf("unterminated bracket expression")
		}
		if pat[j] == ']' && !first {
			break
		}
		first = false
		lo, class, err := readChar()
		if err != nil {
			return 0, "", err
		}
		if lo < 0 {
			b.WriteString(class)
			continue
		}
		// A range lo-hi, unless the '-' is the last character.
		if j+1 < len(pat) && pat[j] == '-' && pat[j+1] != ']' {
			j++
			hi, _, err := readChar()
			if err != nil {
				return 0, "", err
			}
			if hi < 0 {
				return 0, "", fmt.Errorf("invalid range end")
			}
			if hi < lo {
				return 0, "", fmt.Errorf("invalid range")
			}
			b.WriteString(quoteChar(byte(lo)) + "-" + quoteChar(byte(hi)))
			continue
		}
		b.WriteString(quoteChar(byte(lo)))
	}
	if negate {
		// With REG_NEWLINE a non-matching list does not match newline.
		b.WriteString(`\n`)
	}
	b.WriteByte(']')
	return j, b.String(), nil
}

// regexSubject converts a byte string to a string in which every byte is
// one character, and returns a function mapping offsets in the converted
// string back to byte offsets.
func regexSubject(s []byte) (string, func(int) int) {
	ascii := true
	for _, c := range s {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return string(s), func(i int) int { return i }
	}
	var b strings.Builder
	b.Grow(len(s) * 2)
	for _, c := range s {
		b.WriteString(latin1(c))
	}
	str := b.String()
	return str, func(i int) int {
		n := 0
		for k := 0; k < i; {
			if str[k] < 0x80 {
				k++
			} else {
				k += 2
			}
			n++
		}
		return n
	}
}
