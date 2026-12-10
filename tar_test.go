package magic

import (
	"fmt"
	"testing"
)

// makeTarHeader builds a 1024-byte buffer whose first record is a tar
// header with the given magic field and a correct checksum.
func makeTarHeader(name, magic string) []byte {
	b := make([]byte, 1024)
	copy(b[0:], name)
	copy(b[100:], "0000644\x00")
	copy(b[108:], "0001750\x00")
	copy(b[116:], "0001750\x00")
	copy(b[124:], "00000000005\x00")
	copy(b[136:], "14514155203\x00")
	b[156] = '0'
	copy(b[257:], magic)
	copy(b[512:], "hello")
	for i := 148; i < 156; i++ {
		b[i] = ' '
	}
	sum := 0
	for _, c := range b[:512] {
		sum += int(c)
	}
	copy(b[148:], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

func TestTarType(t *testing.T) {
	tests := []struct {
		name string
		buf  []byte
		want int
	}{
		{"v7", makeTarHeader("hello.txt", ""), 1},
		{"posix", makeTarHeader("hello.txt", "ustar\x0000"), 2},
		{"gnu", makeTarHeader("hello.txt", "ustar  \x00"), 3},
		{"gpkg", makeTarHeader("foo-1.0/gpkg-1", "ustar\x0000"), 0},
		{"short", makeTarHeader("hello.txt", "")[:511], 0},
	}
	for _, tc := range tests {
		if got := tarType(tc.buf); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}

	bad := makeTarHeader("hello.txt", "ustar\x0000")
	bad[0] = 'H'
	if got := tarType(bad); got != 0 {
		t.Errorf("bad checksum: got %d, want 0", got)
	}
	blank := make([]byte, 512)
	if got := tarType(blank); got != 0 {
		t.Errorf("zero block: got %d, want 0", got)
	}
}

func TestTarFromOct(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		{"0001234\x00", 01234},
		{"  1234 \x00", 01234},
		{"        ", -1},
		{"0001238\x00", -1},
		{"\x00\x00\x00\x00\x00\x00\x00\x00", 0},
	}
	for _, tc := range tests {
		if got := tarFromOct([]byte(tc.in)); got != tc.want {
			t.Errorf("tarFromOct(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestTarOutput(t *testing.T) {
	tests := []struct {
		flags Flags
		buf   []byte
		want  string
	}{
		{0, makeTarHeader("hello.txt", ""), "tar archive"},
		{0, makeTarHeader("hello.txt", "ustar\x0000"), "POSIX tar archive"},
		{0, makeTarHeader("hello.txt", "ustar  \x00"), "POSIX tar archive (GNU)"},
		{MimeType, makeTarHeader("hello.txt", "ustar\x0000"), "application/x-tar"},
		{MimeType, makeTarHeader("hello.txt", ""), "application/x-tar"},
	}
	for _, tc := range tests {
		if got := bufferAs(t, tc.flags, tc.buf); got != tc.want {
			t.Errorf("flags %#x: got %q, want %q", tc.flags, got, tc.want)
		}
	}
}
