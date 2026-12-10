package magic

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The escaped form is printable ASCII for every input, and it is
// libmagic's C-locale form: \ooo for each byte outside 0x20..0x7e.
func TestEscapeOutput(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"plain text, 100%", "plain text, 100%"},
		{"caf\xc3\xa9", `caf\303\251`},
		{"5.25\xe2\x80\xb3", `5.25\342\200\263`},
		{"a\nb\tc\x7f", `a\012b\011c\177`},
		{"\xff\xfe\x80", `\377\376\200`},
		{"back\\slash", "back\\slash"},
		{"\x1b[31m", `\033[31m`},
	}
	for _, c := range cases {
		if got := escapeOutput([]byte(c.in)); got != c.want {
			t.Errorf("escapeOutput(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	all := make([]byte, 0, 255)
	for c := 1; c < 256; c++ {
		all = append(all, byte(c))
	}
	for _, c := range []byte(escapeOutput(all)) {
		if c < 0x20 || c > 0x7e {
			t.Fatalf("escaped output contains byte %#x", c)
		}
	}
}

// A NUL produced by a format ends that piece of the description only,
// with and without Raw: the output is a C string in libmagic.
// Reference (libmagic 5.48): "A tail 7" for both flag values.
func TestNULEndsOnePieceOfOutput(t *testing.T) {
	const rules = "0\tbyte\tx\tA%cB\n>1\tbyte\tx\ttail %d\n"
	data := []byte("\x00\x07rest")
	for _, f := range []Flags{0, Raw} {
		m, err := New(WithMagicData("nul", []byte(rules)), WithFlags(f))
		if err != nil {
			t.Fatal(err)
		}
		got, err := m.Buffer(data)
		if err != nil || got != "A tail 7" {
			t.Errorf("flags %#x: got %q, %v; want %q", int(f), got, err, "A tail 7")
		}
	}
}

// Text that comes from outside the magic database (here a link target)
// is escaped like the rest; Raw returns it as it is.
// Reference (libmagic 5.48): "broken symbolic link to caf\303\251".
func TestNonASCIIOutput(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("needs symbolic links")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("caf\xc3\xa9", link); err != nil {
		t.Skip(err)
	}
	for _, c := range []struct {
		flags Flags
		want  string
	}{
		{0, `broken symbolic link to caf\303\251`},
		{Raw, "broken symbolic link to caf\xc3\xa9"},
	} {
		m, err := New(WithFlags(c.flags))
		if err != nil {
			t.Fatal(err)
		}
		got, err := m.File(link)
		if err != nil || got != c.want {
			t.Errorf("flags %#x: got %q, %v; want %q", int(c.flags), got, err, c.want)
		}
		if c.flags == 0 && strings.ContainsFunc(got, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Errorf("escaped output is not printable ASCII: %q", got)
		}
	}
}
