package magic

import (
	"strings"
	"testing"
)

// A tar member has to be named <something>/gpkg-1 to be left to the magic
// rules as a Gentoo package: the name "/gpkg-1" alone is too short.
// Reference (libmagic 5.48): "POSIX tar archive" and
// `Gentoo GLEP 78 (GPKG) binary package for "a"`.
func TestTarGPKGNameLength(t *testing.T) {
	for _, c := range []struct {
		name string
		want int
	}{
		{"/gpkg-1", 2},
		{"a/gpkg-1", 0},
		{"gpkg-1", 2},
		{"/gpkg-10", 2},
	} {
		if got := tarType(makeTarHeader(c.name, "ustar\x0000")); got != c.want {
			t.Errorf("tarType(member %q) = %d, want %d", c.name, got, c.want)
		}
	}
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.Buffer(makeTarHeader("/gpkg-1", "ustar\x0000"))
	if err != nil || got != "POSIX tar archive" {
		t.Errorf("got %q, %v", got, err)
	}
}

// A DER length is accumulated without a check, so high bytes that are
// shifted out do not make the element invalid.
// Reference (libmagic 5.48): "DER sequence, int 7" for both inputs.
func TestDERLongLengthWraps(t *testing.T) {
	const rules = "0\tder\tseq\tDER sequence\n>&0\tder\tint1=07\t\\b, int 7\n"
	m, err := New(WithMagicData("der", []byte(rules)))
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{
		"\x30\x05\x02\x01\x07\x00\x00\x00",
		"\x30\x8a\xff\xff\x00\x00\x00\x00\x00\x00\x00\x05\x02\x01\x07\x00\x00\x00",
	} {
		got, err := m.Buffer([]byte(in))
		if err != nil || got != "DER sequence, int 7" {
			t.Errorf("%x: got %q, %v", in, got, err)
		}
	}
	// A length that really is too large for the data is still rejected.
	p := 1
	bad := []byte("\x30\x84\x7f\xff\xff\xff\x02\x01\x07")
	if got := derGetLength(bad, &p, len(bad)); got != derBad {
		t.Errorf("oversized length accepted: %#x", got)
	}
}

// An offset that ends up negative is outside the data, whatever its size.
func TestNegativeOffsetIsOutOfRange(t *testing.T) {
	const rules = "0\tstring\tAB\tpair\n>&-10\tbyte\tx\tnever %d\n"
	m, err := New(WithMagicData("neg", []byte(rules)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.Buffer([]byte("ABCDEFGH"))
	if err != nil || got != "pair" {
		t.Errorf("got %q, %v; want %q", got, err, "pair")
	}
}

// One piece of a description is limited to 1024 bytes, as in libmagic,
// and going over it is an error rather than a shortened description. This
// pins the behaviour: the content of a file or the length of a name can
// select an error instead of a result (see docs/untrusted-input.md).
// Reference (libmagic 5.48): NULL, "Output buffer space exceeded 1055+0".
func TestOversizedOutputIsAnError(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	name := "/" + strings.Repeat("x", 200) + "/" + strings.Repeat("y", 200) +
		"/" + strings.Repeat("z", 200) + "/" + strings.Repeat("w", 200) +
		"/" + strings.Repeat("v", 200) + "/missing"
	got, err := m.File(name)
	if err == nil || !strings.Contains(err.Error(), "output buffer space exceeded") {
		t.Errorf("got %q, %v", got, err)
	}
}
