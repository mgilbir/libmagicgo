package magic

import (
	"strings"
	"testing"
	"time"
)

func TestCSprintf(t *testing.T) {
	tests := []struct {
		format string
		arg    cArg
		want   string
	}{
		{"version %d", intArg(3), "version 3"},
		{"%u", intArg(-1), "4294967295"},
		{"%x", intArg(-1), "ffffffff"},
		{"%#x", intArg(255), "0xff"},
		{"%#x", intArg(0), "0"},
		{"%04X", intArg(0xab), "00AB"},
		{"%llx", longlongArg(-1), "ffffffffffffffff"},
		{"%lld", longlongArg(-5), "-5"},
		{"%c", intArg('A'), "A"},
		{"%c", intArg(0xe9), "\xe9"},
		{"%o", intArg(8), "10"},
		{"%#o", intArg(8), "010"},
		{"%-5d|", intArg(42), "42   |"},
		{"%5d", intArg(42), "   42"},
		{"%.3d", intArg(7), "007"},
		{"%s", strArg("abc"), "abc"},
		{"%.2s", strArg("abc"), "ab"},
		{"[%-6s]", strArg("abc"), "[abc   ]"},
		{"[%6s]", strArg("abc"), "[   abc]"},
		{"%g", doubleArg(0.5), "0.5"},
		{"%g", doubleArg(100000), "100000"},
		{"%g", doubleArg(1234567), "1.23457e+06"},
		{"%.1f", doubleArg(2.25), "2.2"},
		{"%e", doubleArg(1), "1.000000e+00"},
		{"no format", intArg(1), "no format"},
	}
	for _, tt := range tests {
		if got := cSprintf(tt.format, tt.arg); got != tt.want {
			t.Errorf("cSprintf(%q) = %q, want %q", tt.format, got, tt.want)
		}
	}
}

func TestTranslateERE(t *testing.T) {
	tests := []struct {
		pat     string
		subject string
		match   string // "" = no match
	}{
		{`^#!.*perl`, "#!/usr/bin/perl\n", "#!/usr/bin/perl"},
		{`[]a]+`, "x]a]y", "]a]"},
		{`[^a]`, "\nb", "b"}, // REG_NEWLINE: [^a] does not match \n
		{`a{2,3}`, "aaaa", "aaa"},
		{`x{`, "x{", "x{"},
		{`*a`, "*a", "*a"},
		{`\<foo\>`, "a foo b", "foo"},
		{`[[:digit:]]+`, "ab123c", "123"},
		{`a|ab`, "ab", "ab"}, // leftmost-longest
		{`[\]x`, `\x`, `\x`}, // backslash is literal in brackets
		{`[a-c-]+`, "b-c", "b-c"},
		{`.`, "\xe9", "\xe9"}, // one byte is one character
		{`^b`, "a\nb", "b"},   // ^ matches after newline
	}
	for _, tt := range tests {
		re, err := compileRegex(tt.pat, false)
		if err != nil {
			t.Errorf("compileRegex(%q): %v", tt.pat, err)
			continue
		}
		str, toByte := regexSubject([]byte(tt.subject))
		loc := re.FindStringIndex(str)
		got := ""
		if loc != nil {
			got = tt.subject[toByte(loc[0]):toByte(loc[1])]
		}
		if got != tt.match {
			t.Errorf("regex %q on %q: got %q, want %q", tt.pat, tt.subject, got, tt.match)
		}
	}
	if _, err := compileRegex(`(a)\1`, false); err == nil {
		t.Errorf("back reference should be rejected")
	}
}

func parseOne(t *testing.T, src string) []*entry {
	t.Helper()
	l := &loader{}
	l.loadFile("test", strings.NewReader(src))
	if len(l.errs) > 0 {
		t.Fatalf("parse errors: %v", l.errs)
	}
	var out []*entry
	for _, me := range l.sets[0] {
		out = append(out, me.mp...)
	}
	return out
}

func TestParseLine(t *testing.T) {
	es := parseOne(t, "0\tbelong&0xffff0000\t0x12340000\tTest %x\n"+
		">(4.l+2)\tubyte\t>3\t\\b, more\n"+
		">>&-1\tstring/cW\tab\\ c\tx\n"+
		"!:mime\tapplication/x-test\n"+
		"!:ext\ttst/tes\n")
	if len(es) != 3 {
		t.Fatalf("got %d entries", len(es))
	}
	m := es[0]
	if m.typ != typeBelong || m.reln != '=' || m.q != 0x12340000 || m.numMask() != 0xffffffffffff0000 {
		t.Errorf("entry 0: typ=%d reln=%c q=%#x mask=%#x", m.typ, m.reln, m.q, m.numMask())
	}
	m = es[1]
	if m.flag&flagIndir == 0 || m.inType != typeLelong || m.inOp&opMask != opAdd || m.inOffset != 2 {
		t.Errorf("entry 1 indirection: flag=%#x inType=%d inOp=%#x inOffset=%d", m.flag, m.inType, m.inOp, m.inOffset)
	}
	if m.flag&flagUnsigned == 0 || m.reln != '>' || m.q != 3 || m.flag&flagNoSpace == 0 || m.desc != ", more" {
		t.Errorf("entry 1: %+v", m)
	}
	m = es[2]
	if m.flag&flagOffAdd == 0 || m.flag&flagOffNegative == 0 || m.offset != 1 {
		t.Errorf("entry 2 offset: flag=%#x offset=%d", m.flag, m.offset)
	}
	if string(m.str) != "ab c" || m.strFlags() != strIgnoreLowercase|strCompactWhitespace {
		t.Errorf("entry 2 string: %q flags=%#x", m.str, m.strFlags())
	}
	if m.mime != "application/x-test" || m.ext != "tst/tes" {
		t.Errorf("entry 2 annotations: mime=%q ext=%q", m.mime, m.ext)
	}
}

func TestParseErrors(t *testing.T) {
	for _, src := range []string{
		">0 byte 1 continuation without parent\n",
		"0 notatype 1 x\n",
		"0 byte 1 %s bad format\n",
		"0 byte 0x1ff overflow\n",
		"&0 byte 1 relative at level 0\n",
	} {
		l := &loader{}
		l.loadFile("test", strings.NewReader(src))
		if len(l.errs) == 0 {
			t.Errorf("expected an error for %q", src)
		}
	}
}

func TestFileStrncmp(t *testing.T) {
	tests := []struct {
		pat, data string
		flags     uint32
		match     bool
	}{
		{"abc", "abcdef", 0, true},
		{"abc", "abd", 0, false},
		{"abc", "ABC", strIgnoreLowercase, true},
		{"a b", "a    b", strCompactWhitespace, true},
		{"a b", "ab", strCompactWhitespace, false},
		{"a b", "ab", strCompactOptionalWhitespace, true},
		{"foo", "foobar", strFullWord, false},
		{"foo", "foo bar", strFullWord, true},
	}
	for _, tt := range tests {
		data := make([]byte, 128)
		copy(data, tt.data)
		v := fileStrncmp([]byte(tt.pat), data, len(tt.pat), len(data), tt.flags)
		if (v == 0) != tt.match {
			t.Errorf("fileStrncmp(%q, %q, %#x) = %d", tt.pat, tt.data, tt.flags, v)
		}
	}
}

func TestCustomMagic(t *testing.T) {
	src := `
0	string	GOMAGIC	Go magic test
>7	byte	x	\b, version %d
>8	leshort	>0x100	\b, big
!:mime	application/x-go-magic
>8	leshort	<0x101	\b, small
>10	string	x	\b, name "%s"
0	name	sub
>0	byte	1	one
>0	byte	2	two
0	string	USE	user
>3	use	sub
`
	m, err := New(WithMagicData("test.magic", []byte(src)), WithLocation(time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.Buffer([]byte("GOMAGIC\x05\x00\x02hello\x00"))
	if err != nil {
		t.Fatal(err)
	}
	if want := `Go magic test, version 5, big, name "hello"`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	got, _ = m.WithFlags(MimeType).Buffer([]byte("GOMAGIC\x05\x00\x02hello\x00"))
	if want := "application/x-go-magic"; got != want {
		t.Errorf("mime: got %q, want %q", got, want)
	}
	got, _ = m.Buffer([]byte("USE\x02"))
	if want := "user two"; got != want {
		t.Errorf("use: got %q, want %q", got, want)
	}
}

func TestEmptyAndShort(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		in   string
		want string
	}{
		{"", "empty"},
		{"a", "very short file (no magic)"},
		{"hello world\n", "ASCII text"},
		{"hello\r\nworld\r\n", "ASCII text, with CRLF line terminators"},
		{"h\xc3\xa9llo w\xc3\xb6rld\n", "Unicode text, UTF-8 text"},
		{"\x00\x01\x02\x03\x04\x05\x06\xff", "data"},
	} {
		got, err := m.Buffer([]byte(tt.in))
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("Buffer(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestMIMEType(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00")
	got, err := MIMEType(png)
	if err != nil {
		t.Fatal(err)
	}
	if got != "image/png" {
		t.Errorf("MIMEType(png) = %q", got)
	}
	m, _ := New(WithFlags(Mime))
	got, _ = m.Buffer([]byte("plain text\n"))
	if got != "text/plain; charset=us-ascii" {
		t.Errorf("Mime(text) = %q", got)
	}
}

func TestCSprintfIntegerFlags(t *testing.T) {
	// Expected values produced by the system C printf.
	cases := []struct {
		f    string
		v    int64
		want string
	}{
		{"%#02x", 2, "0x2"}, {"%#x", 0, "0"}, {"%#o", 8, "010"},
		{"%05d", -42, "-0042"}, {"%-5d|", 7, "7    |"}, {"%+d", 5, "+5"},
		{"%.3x", 10, "00a"}, {"%#.0x", 0, ""}, {"%08.3d", 12, "     012"},
		{"% d", 3, " 3"}, {"%#5x", 255, " 0xff"}, {"%#05x", 255, "0x0ff"},
	}
	for _, c := range cases {
		if got := cSprintf(c.f, intArg(c.v)); got != c.want {
			t.Errorf("cSprintf(%q, %d) = %q, want %q", c.f, c.v, got, c.want)
		}
	}
}

// The text/binary classification of an entry depends on its top-level line
// only, never on its continuations.
func TestTestTypeIgnoresContinuations(t *testing.T) {
	for _, tt := range []struct {
		src       string
		bin, text bool
	}{
		{"0\tsearch/100\tabc\tx\n>0\tbyte\tx\ty\n", false, true},
		{"0\tregex\tabc\tx\n>0\tbelong\tx\ty\n", false, true},
		{"0\tsearch/100\t\\001\\002\tx\n>0\tstring\tabc\ty\n", true, false},
		{"0\tsearch/100/b\tabc\tx\n>0\tsearch/10\tdef\ty\n", true, false},
		{"0\tsearch/100/t\t\\001\tx\n>0\tbyte\tx\ty\n", false, true},
		{"0\tstring\tabc\tx\n>0\tsearch/10\tdef\ty\n", true, false},
		{"0\tbyte\t1\tx\n>0\tsearch/10/t\tdef\ty\n", true, false},
	} {
		l := &loader{}
		l.loadFile("test", strings.NewReader(tt.src))
		if len(l.errs) > 0 {
			t.Fatalf("%q: %v (%v)", tt.src, l.errs, l.warnings)
		}
		m := finalize(l.sets[0])[0]
		if got := m.flag&flagBinTest != 0; got != tt.bin {
			t.Errorf("%q: binary test = %v, want %v", tt.src, got, tt.bin)
		}
		if got := m.flag&flagTextTest != 0; got != tt.text {
			t.Errorf("%q: text test = %v, want %v", tt.src, got, tt.text)
		}
	}
}
