package magic

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// The flags must have libmagic's values (magic.h of file 5.48).
func TestFlagValuesMatchLibmagic(t *testing.T) {
	for _, tt := range []struct {
		name string
		got  Flags
		want uint32
	}{
		{"MAGIC_SYMLINK", Symlink, 0x0000002},
		{"MAGIC_COMPRESS", Compress, 0x0000004},
		{"MAGIC_DEVICES", Devices, 0x0000008},
		{"MAGIC_MIME_TYPE", MimeType, 0x0000010},
		{"MAGIC_CONTINUE", Continue, 0x0000020},
		{"MAGIC_RAW", Raw, 0x0000100},
		{"MAGIC_ERROR", Error, 0x0000200},
		{"MAGIC_MIME_ENCODING", MimeEncoding, 0x0000400},
		{"MAGIC_MIME", Mime, 0x0000410},
		{"MAGIC_APPLE", Apple, 0x0000800},
		{"MAGIC_EXTENSION", Extension, 0x1000000},
		{"MAGIC_COMPRESS_TRANSP", CompressTransp, 0x2000000},
		{"MAGIC_NO_CHECK_COMPRESS", NoCheckCompress, 0x0001000},
		{"MAGIC_NO_CHECK_TAR", NoCheckTar, 0x0002000},
		{"MAGIC_NO_CHECK_SOFT", NoCheckSoft, 0x0004000},
		{"MAGIC_NO_CHECK_ELF", NoCheckELF, 0x0010000},
		{"MAGIC_NO_CHECK_TEXT", NoCheckText, 0x0020000},
		{"MAGIC_NO_CHECK_CDF", NoCheckCDF, 0x0040000},
		{"MAGIC_NO_CHECK_CSV", NoCheckCSV, 0x0080000},
		{"MAGIC_NO_CHECK_ENCODING", NoCheckEncoding, 0x0200000},
		{"MAGIC_NO_CHECK_JSON", NoCheckJSON, 0x0400000},
		{"MAGIC_NO_CHECK_SIMH", NoCheckSIMH, 0x0800000},
	} {
		if uint32(tt.got) != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, uint32(tt.got), tt.want)
		}
	}
}

func TestOptionValidation(t *testing.T) {
	for name, o := range map[string]Option{
		"WithLocation(nil)":    WithLocation(nil),
		"WithMagicFS(nil)":     WithMagicFS(nil, "."),
		"WithMagicFiles(\"\")": WithMagicFiles(""),
		"WithMagicFiles()":     WithMagicFiles(),
		"WithBytesMax(0)":      WithBytesMax(0),
		"WithBytesMax(-1)":     WithBytesMax(-1),
		"WithIndirectMax(0)":   WithIndirectMax(0),
		"WithNameMax(0)":       WithNameMax(0),
		"WithRegexMax(0)":      WithRegexMax(0),
	} {
		if m, err := New(o); err == nil || m != nil {
			t.Errorf("%s: New succeeded", name)
		}
	}
}

const customPNG = "0\tstring\t\\x89PNG\tcustom png rule\n"

var pngBytes = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00")

func TestWithDefaultMagic(t *testing.T) {
	gz := []byte("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03abcdefgh")
	for _, tt := range []struct {
		name            string
		opts            []Option
		wantPNG, wantGz string
	}{
		{"custom only", []Option{WithMagicData("c", []byte(customPNG))}, "custom png rule", "data"},
		{"custom then default", []Option{WithMagicData("c", []byte(customPNG)), WithDefaultMagic()},
			"custom png rule", "gzip compressed data"},
		{"default then custom", []Option{WithDefaultMagic(), WithMagicData("c", []byte(customPNG))},
			"PNG image data", "gzip compressed data"},
		{"default only, explicit", []Option{WithDefaultMagic()}, "PNG image data", "gzip compressed data"},
	} {
		m, err := New(tt.opts...)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got, err := m.Buffer(pngBytes); err != nil || !strings.HasPrefix(got, tt.wantPNG) {
			t.Errorf("%s: png: %q, %v; want prefix %q", tt.name, got, err, tt.wantPNG)
		}
		if got, err := m.Buffer(gz); err != nil || !strings.HasPrefix(got, tt.wantGz) {
			t.Errorf("%s: gzip: %q, %v; want prefix %q", tt.name, got, err, tt.wantGz)
		}
	}

	// With Continue both databases report.
	m, err := New(WithFlags(Continue), WithMagicData("c", []byte(customPNG)), WithDefaultMagic())
	if err != nil {
		t.Fatal(err)
	}
	got, _ := m.Buffer(pngBytes)
	if !strings.Contains(got, "custom png rule") || !strings.Contains(got, "PNG image data") {
		t.Errorf("Continue: %q", got)
	}

	// "use" finds names of the embedded database from a custom one.
	m, err = New(WithMagicData("c", []byte("0\tstring\t\\x89PNG\tvia use:\n>0\tuse\tpng-ihdr\n")), WithDefaultMagic())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := m.Buffer(pngBytes); err != nil || !strings.HasPrefix(got, "via use:") {
		t.Errorf("use across databases: %q, %v", got, err)
	}
}

func TestCompiledDatabaseIsRejectedClearly(t *testing.T) {
	for _, head := range []string{"\x1c\x04\x1e\xf1", "\xf1\x1e\x04\x1c"} {
		data := append([]byte(head), bytes.Repeat([]byte{0, 1, 2, '\n'}, 5000)...)
		_, err := New(WithMagicData("magic.mgc", data))
		var le *LoadError
		if !errors.As(err, &le) {
			t.Fatalf("got %v, want a *LoadError", err)
		}
		if len(le.Errors) != 1 || !strings.Contains(err.Error(), "compiled magic database") {
			t.Errorf("got %d errors: %v", len(le.Errors), err)
		}
	}
}

func TestWithMagicFilesPaths(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "mg")
	sub := filepath.Join(dir, "subdir")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "a"), "0 string ABCD abcd-file\n")
	write(filepath.Join(dir, ".hidden"), "this is not magic\n")
	write(filepath.Join(sub, "ignored"), "this is not magic either\n")

	sep := string(filepath.Separator)
	check := func(p string) {
		t.Helper()
		m, err := New(WithMagicFiles(p))
		if err != nil {
			t.Errorf("WithMagicFiles(%q): %v", p, err)
			return
		}
		if got, _ := m.Buffer([]byte("ABCD")); got != "abcd-file" {
			t.Errorf("WithMagicFiles(%q): %q", p, got)
		}
	}
	for _, p := range []string{
		dir,
		dir + sep,
		dir + sep + ".",
		filepath.Join(dir, "a"),
		dir + sep + "subdir" + sep + "..",
		dir + sep + "subdir" + sep + ".." + sep + "a",
	} {
		check(p)
	}

	// Relative forms, including ones with no base name.
	t.Chdir(dir)
	for _, p := range []string{".", "." + sep, "a", "." + sep + "a", "subdir" + sep + ".."} {
		check(p)
	}
	t.Chdir(sub)
	for _, p := range []string{"..", ".." + sep, ".." + sep + "a"} {
		check(p)
	}

	if _, err := New(WithMagicFiles(filepath.Join(dir, "missing"))); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v; want an fs.ErrNotExist error", err)
	}
}

// errAfterFS serves files whose reads fail after n bytes.
type errAfterFS struct {
	fs.FS
	n   int
	err error
}

type errAfterFile struct {
	fs.File
	n   int
	err error
}

func (f *errAfterFile) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, f.err
	}
	if len(p) > f.n {
		p = p[:f.n]
	}
	n, err := f.File.Read(p)
	f.n -= n
	return n, err
}

func (f errAfterFS) Open(name string) (fs.File, error) {
	fl, err := f.FS.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := fl.Stat(); err == nil && st.IsDir() {
		return fl, nil
	}
	return &errAfterFile{fl, f.n, f.err}, nil
}

// A magic file that cannot be read completely must not load: its missing
// entries would silently never match.
func TestMagicReadErrorFailsLoad(t *testing.T) {
	const src = "0 string AAAA first-rule\n0 string BBBB second-rule\n"
	boom := errors.New("simulated EIO")
	mfs := fstest.MapFS{"m": {Data: []byte(src)}, "d/x": {Data: []byte(src)}}
	for _, root := range []string{"m", "d"} {
		for n := 0; n < len(src); n += 7 {
			m, err := New(WithMagicFS(errAfterFS{mfs, n, boom}, root))
			if m != nil || !errors.Is(err, boom) {
				t.Errorf("%s, error after %d bytes: New returned %v, %v", root, n, m, err)
			}
		}
		if _, err := New(WithMagicFS(errAfterFS{mfs, len(src), io.EOF}, root)); err != nil {
			t.Errorf("%s: complete read: %v", root, err)
		}
	}
}

func TestLoadErrorExplainsItself(t *testing.T) {
	_, err := New(WithMagicData("my.magic", []byte("0 string ABC fine\n0 garbage x y\n0 string DEF fine\n>0 byte 1 %s\n")))
	var le *LoadError
	if !errors.As(err, &le) {
		t.Fatalf("got %v, want a *LoadError", err)
	}
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("errors.As does not find a *ParseError in %v", err)
	}
	if pe.File != "my.magic" || pe.Line != 2 {
		t.Errorf("first error at %s:%d, want my.magic:2", pe.File, pe.Line)
	}
	for _, want := range []string{"my.magic, 2: invalid magic line: type `garbage x y' invalid", "my.magic, 4: invalid magic line: Printf format is not valid for type `byte'"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestLimitOptions(t *testing.T) {
	const nested = "0 name a\n>0 use b\n0 name b\n>0 use c\n0 name c\n>0 byte x deep\n0 string X top\n>0 use a\n"
	m, err := New(WithMagicData("t", []byte(nested)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := m.Buffer([]byte("XY")); err != nil || got != "top deep" {
		t.Errorf("default name max: %q, %v", got, err)
	}
	m, _ = New(WithMagicData("t", []byte(nested)), WithNameMax(2))
	if _, err := m.Buffer([]byte("XY")); err == nil || !strings.Contains(err.Error(), "name use count") {
		t.Errorf("WithNameMax(2): %v", err)
	}

	const indir = "0 string X top\n>1 indirect x\n0 string Y inner\n"
	m, _ = New(WithMagicData("t", []byte(indir)))
	if got, err := m.Buffer([]byte("XY ")); err != nil || got != "topinner" {
		t.Errorf("default indirect max: %q, %v", got, err)
	}
	// Every X leads to another indirect entry.
	m, _ = New(WithMagicData("t", []byte(indir)), WithIndirectMax(3))
	if _, err := m.Buffer([]byte("XXXXXXXX")); err == nil || !strings.Contains(err.Error(), "indirect count") {
		t.Errorf("WithIndirectMax(3): %v", err)
	}
	if got, err := m.Buffer([]byte("XXY ")); err != nil || got != "toptopinner" {
		t.Errorf("WithIndirectMax(3), two levels: %q, %v", got, err)
	}

	const re = "0 regex needle found\n"
	data := append(bytes.Repeat([]byte{'a'}, 100), "needle\n"...)
	m, _ = New(WithMagicData("t", []byte(re)))
	if got, _ := m.Buffer(data); !strings.HasPrefix(got, "found") {
		t.Errorf("default regex max: %q", got)
	}
	m, _ = New(WithMagicData("t", []byte(re)), WithRegexMax(50))
	if got, _ := m.Buffer(data); strings.HasPrefix(got, "found") {
		t.Errorf("WithRegexMax(50): %q", got)
	}
}

func TestWarningsIsACopy(t *testing.T) {
	m, err := New(WithMagicData("t", []byte("0 string/7 ABC x\n>0 regex [ y\n")))
	if err != nil {
		t.Fatal(err)
	}
	w := m.Warnings()
	if len(w) == 0 {
		t.Skip("no warnings to test with")
	}
	w[0] = nil
	if m.Warnings()[0] == nil {
		t.Error("Warnings returns the internal slice")
	}
}

func TestMIMETypeFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.png")
	if err := os.WriteFile(p, pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := MIMETypeFile(p); err != nil || got != "image/png" {
		t.Errorf("%q, %v", got, err)
	}
	if got, err := MIMETypeFile(p + ".missing"); got != "" || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %q, %v", got, err)
	}
}

func TestContextCancelled(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "x.png")
	if err := os.WriteFile(p, pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := m.BufferContext(ctx, pngBytes); got != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("BufferContext: %q, %v", got, err)
	}
	if got, err := m.FileContext(ctx, p); got != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("FileContext: %q, %v", got, err)
	}
	if got, err := m.ReaderContext(ctx, bytes.NewReader(pngBytes)); got != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("ReaderContext: %q, %v", got, err)
	}
	// The same Magic keeps working afterwards.
	if got, err := m.BufferContext(context.Background(), pngBytes); err != nil || !strings.HasPrefix(got, "PNG image data") {
		t.Errorf("after cancellation: %q, %v", got, err)
	}

	cause := errors.New("budget spent")
	cctx, ccancel := context.WithCancelCause(context.Background())
	ccancel(cause)
	if _, err := m.BufferContext(cctx, pngBytes); !errors.Is(err, cause) {
		t.Errorf("cause: %v", err)
	}
}

// A lookup that is slow because of its input stops when the deadline
// passes, not when the work is done.
func TestContextDeadlineInterruptsMatching(t *testing.T) {
	// A case-insensitive search has no fast path: it compares at every
	// offset of the range. /b makes it a binary test, which sees the
	// whole buffer (text tests see the first 64 KiB).
	var src strings.Builder
	for c := 'a'; c < 'a'+4; c++ {
		src.WriteString("0 search/400000000/cb zzzzzzz" + string(c) + " never\n")
	}
	m, err := New(WithMagicData("t", []byte(src.String())))
	if err != nil {
		t.Fatal(err)
	}
	// Binary data: /b tests are skipped for text.
	data := bytes.Repeat([]byte("\x01zzzzzz"), 8<<20/7)

	start := time.Now()
	if got, err := m.Buffer(data); err != nil || got == "never" {
		t.Fatalf("uncancelled: %q, %v", got, err)
	}
	full := time.Since(start)
	if full < 100*time.Millisecond {
		t.Skipf("the slow lookup only took %v; nothing to interrupt", full)
	}

	ctx, cancel := context.WithTimeout(context.Background(), full/20)
	defer cancel()
	start = time.Now()
	got, err := m.BufferContext(ctx, data)
	took := time.Since(start)
	if got != "" || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%q, %v; want context.DeadlineExceeded", got, err)
	}
	if took > full/2 {
		t.Errorf("cancelled lookup took %v of the %v the full lookup takes", took, full)
	}
}
