package magic

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadHead(t *testing.T) {
	src := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	for _, tt := range []struct {
		name      string
		size      int
		hint      int64
		limit     int
		wantLen   int
		truncated bool
	}{
		{"empty", 0, 0, 100, 0, false},
		{"exact hint", 1000, 1000, 1 << 20, 1000, false},
		{"no hint", 1000, 0, 1 << 20, 1000, false},
		{"hint too small", 5000, 10, 1 << 20, 5000, false},
		{"hint too large", 10, 5000, 1 << 20, 10, false},
		{"at limit", 1000, 1000, 1000, 1000, false},
		{"one over limit", 1001, 1001, 1000, 1000, true},
		{"far over limit", 65536, 65536, 1000, 1000, true},
		{"over limit, no hint", 65536, 0, 1000, 1000, true},
		{"limit below minimum capacity", 100, 100, 7, 7, true},
		{"limit 1", 2, 2, 1, 1, true},
		{"huge limit", 1000, 1000, math.MaxInt, 1000, false},
		{"huge limit and hint", 1000, math.MaxInt64, math.MaxInt, 1000, false},
	} {
		for _, wrap := range []struct {
			name string
			f    func(io.Reader) io.Reader
		}{
			{"plain", func(r io.Reader) io.Reader { return r }},
			{"one byte", iotest.OneByteReader},
			{"data with EOF", iotest.DataErrReader},
		} {
			got, truncated, err := readHead(wrap.f(bytes.NewReader(src[:tt.size])), tt.hint, tt.limit, headAll)
			if err != nil {
				t.Errorf("%s/%s: %v", tt.name, wrap.name, err)
				continue
			}
			if !bytes.Equal(got, src[:tt.wantLen]) || truncated != tt.truncated {
				t.Errorf("%s/%s: got %d bytes, truncated=%v; want %d, %v",
					tt.name, wrap.name, len(got), truncated, tt.wantLen, tt.truncated)
			}
		}
	}

	boom := errors.New("boom")
	if _, _, err := readHead(iotest.ErrReader(boom), 0, 100, headAll); err != boom {
		t.Errorf("read error: got %v", err)
	}
	if _, _, err := readHead(io.MultiReader(bytes.NewReader(src[:100]), iotest.ErrReader(boom)), 0, 100, headAll); err != boom {
		t.Errorf("read error while probing for more data: got %v", err)
	}
}

// chunkReader returns the given chunks, one per Read.
type chunkReader struct{ chunks [][]byte }

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[0])
	if n < len(c.chunks[0]) {
		c.chunks[0] = c.chunks[0][n:]
	} else {
		c.chunks = c.chunks[1:]
	}
	return n, nil
}

func TestReadHeadPipeAndDevice(t *testing.T) {
	full := bytes.Repeat([]byte{'x'}, pipeBuf)
	// A pipe is read until a read returns less than PIPE_BUF.
	got, truncated, err := readHead(&chunkReader{[][]byte{full, full, []byte("tail"), []byte("not read")}}, 0, 1<<20, headPipe)
	if err != nil || truncated || len(got) != 2*pipeBuf+4 {
		t.Errorf("pipe: %d bytes, truncated=%v, err=%v", len(got), truncated, err)
	}
	// The answer does not depend on PIPE_BUF being as small as the first
	// buffer: reads of exactly 512 and of exactly 4096 bytes are both
	// followed, whichever of the two PIPE_BUF is here.
	for _, size := range []int{512, 4096, 65536} {
		blk := bytes.Repeat([]byte{'y'}, size)
		got, truncated, err = readHead(&chunkReader{[][]byte{blk, blk, []byte("tail"), []byte("not read")}}, 0, 1<<20, headPipe)
		want := 2*size + 4
		if size < pipeBuf {
			want = size // a read shorter than PIPE_BUF drains the pipe
		}
		if err != nil || truncated || len(got) != want {
			t.Errorf("pipe, %d-byte writes: %d bytes, truncated=%v, err=%v; want %d", size, len(got), truncated, err, want)
		}
	}
	// A limit below PIPE_BUF is reached, not mistaken for a drained pipe.
	got, truncated, err = readHead(&chunkReader{[][]byte{full, full}}, 0, 100, headPipe)
	if err != nil || !truncated || len(got) != 100 {
		t.Errorf("pipe, small limit: %d bytes, truncated=%v, err=%v", len(got), truncated, err)
	}
	// A device is read until a read returns less than was asked for.
	got, truncated, err = readHead(&chunkReader{[][]byte{[]byte("a line\n"), []byte("not read")}}, 0, 1<<20, headOnce)
	if err != nil || truncated || string(got) != "a line\n" {
		t.Errorf("device: %q, truncated=%v, err=%v", got, truncated, err)
	}
	// An endless device stops at the limit and counts as cut short.
	got, truncated, err = readHead(zeroReader{}, 0, 3<<20, headOnce)
	if err != nil || !truncated || len(got) != 3<<20 {
		t.Errorf("endless device: %d bytes, truncated=%v, err=%v", len(got), truncated, err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func totalAlloc(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// File must not allocate the whole bytes limit for a small file.
func TestFileAllocationFollowsFileSize(t *testing.T) {
	p := filepath.Join(t.TempDir(), "small.txt")
	if err := os.WriteFile(p, []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{DefaultBytesMax, 1 << 30, math.MaxInt} {
		m, err := New(WithBytesMax(limit))
		if err != nil {
			t.Fatal(err)
		}
		var got string
		alloc := totalAlloc(func() { got, err = m.File(p) })
		if err != nil || got != "ASCII text" {
			t.Errorf("limit %d: %q, %v", limit, got, err)
		}
		// The 64 KiB encoding scan of an ASCII file accounts for most
		// of what is left (more with the race detector); the point is
		// that it is nowhere near the 7 MiB limit.
		if alloc > 1<<20 {
			t.Errorf("limit %d: File allocated %d bytes for a 12 byte file", limit, alloc)
		}
	}
}

func TestFileLargerThanLimit(t *testing.T) {
	src := "100 string MARKER found-marker\n"
	data := make([]byte, 4096)
	data[0] = 1
	copy(data[100:], "MARKER")
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		limit int
		want  string
	}{{4096, "found-marker"}, {4095, "found-marker"}, {106, "found-marker"}, {105, "data"}} {
		m, err := New(WithMagicData("t", []byte(src)), WithBytesMax(tt.limit))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := m.File(p); err != nil || got != tt.want {
			t.Errorf("File, limit %d: %q, %v; want %q", tt.limit, got, err, tt.want)
		}
		if got, err := m.Reader(bytes.NewReader(data)); err != nil || got != tt.want {
			t.Errorf("Reader, limit %d: %q, %v; want %q", tt.limit, got, err, tt.want)
		}
		// Buffer examines everything it is given, like magic_buffer().
		if got, err := m.Buffer(data); err != nil || got != "found-marker" {
			t.Errorf("Buffer, limit %d: %q, %v", tt.limit, got, err)
		}
	}
}

func TestBufferBeyondDefaultLimit(t *testing.T) {
	m, err := New(WithMagicData("t", []byte("7500000 string WXYZ far-magic\n")))
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 7600000)
	data[0] = 1
	copy(data[7500000:], "WXYZ")
	if got, err := m.Buffer(data); err != nil || got != "far-magic" {
		t.Errorf("Buffer: %q, %v", got, err)
	}
	if got, err := m.Reader(bytes.NewReader(data)); err != nil || got != "data" {
		t.Errorf("Reader: %q, %v", got, err)
	}
}

func TestMissingFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "missing")

	// libmagic behaviour: described in the result.
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.File(name)
	if want := "cannot open `" + name + "' (No such file or directory)"; err != nil || got != want {
		t.Errorf("File: %q, %v; want %q", got, err, want)
	}

	// With Error, and for IdentifyFile: a Go error that can be inspected.
	for what, f := range map[string]func() (string, error){
		"Error flag":   func() (string, error) { return m.WithFlags(Error).File(name) },
		"IdentifyFile": func() (string, error) { return IdentifyFile(name) },
	} {
		got, err := f()
		if got != "" || !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %q, %v; want an fs.ErrNotExist error", what, got, err)
		}
		var pe *fs.PathError
		if !errors.As(err, &pe) || pe.Path != name {
			t.Errorf("%s: error %v does not wrap the *fs.PathError", what, err)
		}
	}
}

func TestDirectory(t *testing.T) {
	dir := t.TempDir()
	for _, tt := range []struct {
		flags Flags
		want  string
	}{{0, "directory"}, {MimeType, "inode/directory"}, {Mime, "inode/directory; charset=binary"}} {
		m, _ := New(WithFlags(tt.flags))
		if got, err := m.File(dir); err != nil || got != tt.want {
			t.Errorf("flags %#x: %q, %v; want %q", tt.flags, got, err, tt.want)
		}
	}
	// Extension and Apple have nothing to say about a directory, and
	// reading one fails (libmagic: "cannot read `x' (Is a directory)").
	m, _ := New(WithFlags(Extension))
	if got, err := m.File(dir); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("Extension: %q, %v", got, err)
	}
}
