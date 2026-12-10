package magic

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The tests in this file keep the documentation and the code together.
// Each case names a statement the documentation makes: the value is
// produced by running the package, and the same value must appear, as
// written, in the document that states it. Changing the behaviour without
// the document, or the document without the behaviour, fails here.

// docText returns a document of the repository.
func docText(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// inDoc reports a value the document does not show. Values are looked for
// as inline code, so that a short one such as "data" cannot be satisfied
// by running text.
func inDoc(t *testing.T, doc, name, value string) {
	t.Helper()
	for _, q := range []string{"`" + value + "`", "`` " + value + " ``", "``" + value + "``"} {
		if strings.Contains(doc, q) {
			return
		}
	}
	t.Errorf("%s does not show %q as code", name, value)
}

// docPNG is the smallest input the database describes as a PNG image: the
// signature and an IHDR chunk for a 16 x 16 RGBA image.
var docPNG = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" +
	"\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00")

// docUnknown is content no rule recognises.
var docUnknown = []byte{0x00, 0x01, 0x02, 0xfe, 0xff, 0x7f}

func docGzip(t *testing.T, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestDocumentedResults pins the table "What a result looks like" and the
// notes under it in docs/usage.md.
func TestDocumentedResults(t *testing.T) {
	const name = "docs/usage.md"
	doc := docText(t, name)
	m, err := New(WithLocation(time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	gz := docGzip(t, "hello world\n")
	for _, c := range []struct {
		what  string
		flags Flags
		data  []byte
		want  string
	}{
		{"description", 0, docPNG, "PNG image data, 16 x 16, 8-bit/color RGBA, non-interlaced"},
		{"description, unknown", 0, docUnknown, "data"},
		{"description, empty", 0, nil, "empty"},
		{"description, one byte", 0, []byte("a"), "very short file (no magic)"},
		{"MimeType", MimeType, docPNG, "image/png"},
		{"MimeType, unknown", MimeType, docUnknown, "application/octet-stream"},
		{"MimeType, empty", MimeType, nil, "application/x-empty"},
		{"MimeType, one byte", MimeType, []byte("a"), "application/octet-stream"},
		{"MimeEncoding", MimeEncoding, docPNG, "binary"},
		{"MimeEncoding, text", MimeEncoding, []byte("plain text\n"), "us-ascii"},
		{"MimeEncoding, UTF-8", MimeEncoding, []byte("d\xc3\xa9j\xc3\xa0 vu\n"), "utf-8"},
		{"MimeEncoding, unknown", MimeEncoding, docUnknown, "binary"},
		{"MimeEncoding, empty", MimeEncoding, nil, "binary"},
		{"MimeEncoding, one byte", MimeEncoding, []byte("a"), "binary"},
		{"Mime", Mime, docPNG, "image/png; charset=binary"},
		{"Mime, unknown", Mime, docUnknown, "application/octet-stream; charset=binary"},
		{"Mime, empty", Mime, nil, "application/x-empty; charset=binary"},
		{"Mime, one byte", Mime, []byte("a"), "application/octet-stream; charset=binary"},
		{"Extension", Extension, docPNG, "png"},
		{"Extension, unknown", Extension, docUnknown, "???"},
		{"Extension, empty", Extension, nil, "???"},
		{"Extension, one byte", Extension, []byte("a"), "???"},
		{"Apple, unknown", Apple, docUnknown, "UNKNUNKN"},
		{"Apple, empty", Apple, nil, "UNKNUNKN"},
		{"Apple, one byte", Apple, []byte("a"), "UNKNUNKN"},
		{"Compress", Compress, gz, "ASCII text (gzip compressed data, original size modulo 2^32 12)"},
		{"Compress and Mime", Compress | Mime, gz,
			"text/plain; charset=us-ascii compressed-encoding=application/gzip; charset=binary"},
		{"CompressTransp", CompressTransp, gz, "ASCII text"},
	} {
		got, err := m.WithFlags(c.flags).Buffer(c.data)
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.what, got, err, c.want)
			continue
		}
		inDoc(t, doc, name, c.want)
	}

	// The separator between matches, with and without Raw.
	got, err := m.WithFlags(Continue).Buffer(docPNG)
	if err != nil || len(strings.Split(got, `\012- `)) < 2 || strings.Contains(got, "\n") {
		t.Errorf("Continue: %q, %v", got, err)
	}
	inDoc(t, doc, name, `\012- `)
	got, err = m.WithFlags(Continue | Raw).Buffer(docPNG)
	if err != nil || len(strings.Split(got, "\n- ")) < 2 {
		t.Errorf("Continue|Raw: %q, %v", got, err)
	}
	if !strings.Contains(doc, `strings.Split(s, "\n- ")`) {
		t.Errorf("%s does not show how to split a Raw result", name)
	}
}

// TestDocumentedFileResults pins what docs/usage.md says File reports for
// things that are not regular files with content.
func TestDocumentedFileResults(t *testing.T) {
	const name = "docs/usage.md"
	doc := docText(t, name)
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	for _, c := range []struct {
		what  string
		flags Flags
		path  string
		want  string
		shown string // how the document writes it, when not want itself
	}{
		{"directory", 0, dir, "directory", ""},
		{"directory, MimeType", MimeType, dir, "inode/directory", ""},
		{"empty file", 0, empty, "empty", ""},
		{"empty file, MimeType", MimeType, empty, "inode/x-empty", ""},
		{"missing file, no Error flag", 0, missing,
			"cannot open `" + missing + "' (No such file or directory)",
			"cannot open `x' (No such file or directory)"},
	} {
		got, err := m.WithFlags(c.flags).File(c.path)
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.what, got, err, c.want)
			continue
		}
		if c.shown == "" {
			c.shown = c.want
		}
		inDoc(t, doc, name, c.shown)
	}
}

// TestDocumentedErrors pins the table "Errors" in docs/usage.md: the text
// of each error, and the test the table tells a caller to use.
func TestDocumentedErrors(t *testing.T) {
	const name = "docs/usage.md"
	doc := docText(t, name)
	dir := t.TempDir()

	// Option values.
	for _, c := range []struct {
		opt  Option
		want string
	}{
		{WithBytesMax(0), "magic: bytes max must be positive"},
		{WithLocation(nil), "magic: nil location"},
		{WithMagicFiles(""), "magic: empty magic file path"},
		{WithMagicFiles(), "magic: no magic file given"},
	} {
		m, err := New(c.opt)
		if m != nil || err == nil || err.Error() != c.want {
			t.Errorf("New: got %v, %v; want %q", m, err, c.want)
			continue
		}
		inDoc(t, doc, name, c.want)
	}

	// A magic file that cannot be read: the operating system error, wrapped.
	_, err := New(WithMagicFiles(filepath.Join(dir, "x")))
	var le *LoadError
	if !errors.Is(err, fs.ErrNotExist) || errors.As(err, &le) ||
		!strings.HasPrefix(err.Error(), "magic: cannot read magic file `") {
		t.Errorf("missing magic file: %v", err)
	}
	inDoc(t, doc, name, "magic: cannot read magic file `x': ...")

	// A magic file that does not parse: a LoadError of ParseErrors.
	_, err = New(WithMagicData("broken", []byte("0 nosuchtype x description\n")))
	const parseText = "broken, 1: invalid magic line: type `nosuchtype x description' invalid"
	if !errors.As(err, &le) || len(le.Errors) != 1 || le.Errors[0].Error() != parseText {
		t.Errorf("invalid magic line: %v", err)
	}
	if !strings.Contains(doc, "// "+parseText) {
		t.Errorf("%s does not show %q", name, parseText)
	}

	// A compiled database is a LoadError too.
	mgc := append([]byte{0x1c, 0x04, 0x1e, 0xf1, 0x14, 0, 0, 0}, make([]byte, 368)...)
	_, err = New(WithMagicData("magic.mgc", mgc))
	le = nil
	if !errors.As(err, &le) {
		t.Errorf("compiled database: %v", err)
	}

	// A back-reference loads with a warning and never matches.
	m, err := New(WithMagicData("backref", []byte("0\tregex\t(a)\\\\1\tdoubled a\n")))
	if err != nil || len(m.Warnings()) == 0 {
		t.Errorf("back-reference: %v, warnings %v", err, m.Warnings())
	} else if got, err := m.Buffer([]byte("aa and more")); err != nil || got == "doubled a" {
		t.Errorf("back-reference matched: %q, %v", got, err)
	}

	// File, with the Error flag.
	m, err = New(WithFlags(Error))
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.File(filepath.Join(dir, "x"))
	if got != "" || !errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(err.Error(), "cannot stat `") {
		t.Errorf("File, missing, Error: %q, %v", got, err)
	}
	inDoc(t, doc, name, "cannot stat `x': ...")

	// A directory with Extension or Apple is read, and the read fails.
	for _, f := range []Flags{Extension, Apple} {
		got, err := m.WithFlags(f).File(dir)
		if got != "" || err == nil || !strings.HasPrefix(err.Error(), "cannot read `") {
			t.Errorf("File, directory, %v: %q, %v", f, got, err)
		}
	}
	inDoc(t, doc, name, "cannot read `x': ...")

	// A cancelled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err = m.BufferContext(ctx, docPNG)
	if got != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("BufferContext, cancelled: %q, %v", got, err)
	}

	// A piece of the description over 1,024 bytes: here the name of a
	// file that does not exist, reported without the Error flag.
	m, err = New()
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("/"+strings.Repeat("x", 200), 6)
	got, err = m.File(long)
	const tooLong = "output buffer space exceeded"
	if got != "" || err == nil || err.Error() != tooLong {
		t.Errorf("long description: %q, %v", got, err)
	}
	inDoc(t, doc, name, tooLong)
}

// TestDocumentedLimits pins the defaults the documents quote.
func TestDocumentedLimits(t *testing.T) {
	if DefaultBytesMax != 7<<20 || defaultIndirMax != 50 || defaultNameMax != 150 ||
		defaultRegexMax != 8192 || nonRegularWait != 600*time.Millisecond {
		t.Fatal("a default changed: update docs/usage.md, docs/untrusted-input.md, " +
			"docs/compatibility.md and this test together")
	}
	for name, rows := range map[string][]string{
		"docs/usage.md": {
			"| read limit | `WithBytesMax(n)` | 7 MiB |",
			"| indirect limit | `WithIndirectMax(n)` | 50 |",
			"| name limit | `WithNameMax(n)` | 150 |",
			"| regex window | `WithRegexMax(n)` | 8192 |",
			"600 ms",
		},
		"docs/untrusted-input.md": {
			"the read limit, 7 MiB",
			"| 600 ms |",
			"50 indirect, 150 nested names",
			"| Bytes a regex rule looks at | 8192 |",
		},
	} {
		doc := docText(t, name)
		for _, r := range rows {
			if !strings.Contains(doc, r) {
				t.Errorf("%s does not contain %q", name, r)
			}
		}
	}
}
