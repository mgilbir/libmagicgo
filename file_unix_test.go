//go:build unix && !solaris && !illumos && !aix

package magic

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func mkfifo(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	return p
}

// fileWithin fails the test if File does not return in time. A blocked
// File cannot be cancelled, so the test must not wait for it.
func fileWithin(t *testing.T, m *Magic, name string, d time.Duration) (string, error) {
	t.Helper()
	type res struct {
		s   string
		err error
	}
	c := make(chan res, 1)
	go func() {
		s, err := m.File(name)
		c <- res{s, err}
	}()
	select {
	case r := <-c:
		return r.s, r.err
	case <-time.After(d):
		t.Fatalf("File(%s) with flags %#x still blocked after %v", name, m.Flags(), d)
		return "", nil
	}
}

// File must return promptly for a FIFO under every flag set, whether or
// not somebody has it open for writing. Results are libmagic 5.48's.
func TestFIFODoesNotBlock(t *testing.T) {
	cases := []struct {
		flags Flags
		want  string
	}{
		{0, "fifo (named pipe)"},
		{MimeType, "inode/fifo"},
		{Mime, "inode/fifo; charset=binary"},
		{Extension, "writable, no read permission"},
		{Apple, "writable, no read permission"},
		{Extension | Devices, "writable, no read permission"},
		// libmagic returns NULL without an error here; see fsmagic.
		{Devices, "fifo (named pipe)"},
		{Devices | Error, "fifo (named pipe)"},
	}
	for _, writer := range []string{"no writer", "silent writer"} {
		p := mkfifo(t)
		if writer == "silent writer" {
			// Opening for read and write does not block and keeps a
			// writer attached that never writes.
			w, err := os.OpenFile(p, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
		}
		for _, tt := range cases {
			m, err := New(WithFlags(tt.flags))
			if err != nil {
				t.Fatal(err)
			}
			got, err := fileWithin(t, m, p, 5*time.Second)
			if err != nil || got != tt.want {
				t.Errorf("%s, flags %#x: %q, %v; want %q", writer, tt.flags, got, err, tt.want)
			}
		}
	}
}

// With Extension or Apple a FIFO is read; data that is there is used.
func TestFIFOWithData(t *testing.T) {
	p := mkfifo(t)
	w, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Write([]byte("%PDF-1.4\n")); err != nil {
		t.Fatal(err)
	}
	m, _ := New(WithFlags(Extension))
	if got, err := fileWithin(t, m, p, 5*time.Second); err != nil || got != "pdf" {
		t.Errorf("%q, %v; want %q", got, err, "pdf")
	}
}

// A file that turns into a FIFO between the check of its type and the
// open must not block either: the opened file is what gets examined.
func TestOpenedFileTypeIsChecked(t *testing.T) {
	p := mkfifo(t)
	f, err := openForRead(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode()&fs.ModeNamedPipe == 0 {
		t.Fatalf("opened FIFO has mode %v, %v", st.Mode(), err)
	}
}

func TestDevices(t *testing.T) {
	if _, err := os.Stat("/dev/zero"); err != nil {
		t.Skip("no /dev/zero")
	}
	m, _ := New(WithFlags(Devices), WithBytesMax(1<<20))
	if got, err := fileWithin(t, m, "/dev/null", 5*time.Second); err != nil || got != "empty" {
		t.Errorf("/dev/null: %q, %v", got, err)
	}
	if got, err := fileWithin(t, m, "/dev/zero", 5*time.Second); err != nil || got != "data" {
		t.Errorf("/dev/zero: %q, %v", got, err)
	}
}

func TestSymlinks(t *testing.T) {
	dir := t.TempDir()
	mk := func(parts ...string) string { return filepath.Join(append([]string{dir}, parts...)...) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(mk("real", "sub"), 0o755))
	must(os.Mkdir(mk("other"), 0o755))
	must(os.WriteFile(mk("real", "target.txt"), []byte("hello\n"), 0o644))
	must(os.Symlink("../target.txt", mk("real", "sub", "lnk")))
	must(os.Symlink(mk("real", "sub"), mk("other", "alias")))
	must(os.Symlink("nowhere", mk("broken")))
	must(os.Symlink(mk("real", "target.txt"), mk("abs")))

	m, _ := New()
	for _, tt := range []struct {
		name string
		want string
	}{
		{mk("real", "sub", "lnk"), "symbolic link to ../target.txt"},
		// The same link reached through a directory that is a link:
		// "../target.txt" must be resolved by the kernel, not lexically.
		{mk("other", "alias", "lnk"), "symbolic link to ../target.txt"},
		{mk("abs"), "symbolic link to " + mk("real", "target.txt")},
		{mk("broken"), "broken symbolic link to nowhere"},
	} {
		if got, err := m.File(tt.name); err != nil || got != tt.want {
			t.Errorf("%s: %q, %v; want %q", tt.name, got, err, tt.want)
		}
	}

	if got, err := m.WithFlags(MimeType).File(mk("broken")); err != nil || got != "inode/symlink" {
		t.Errorf("broken, MimeType: %q, %v", got, err)
	}
	if got, err := m.WithFlags(Symlink).File(mk("other", "alias", "lnk")); err != nil || got != "ASCII text" {
		t.Errorf("Symlink flag: %q, %v", got, err)
	}
	if _, err := m.WithFlags(Error).File(mk("broken")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("broken, Error: %v; want an fs.ErrNotExist error", err)
	}
	if _, err := IdentifyFile(mk("broken")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("IdentifyFile(broken): %v; want an fs.ErrNotExist error", err)
	}
}

func TestUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte("x\n"), 0); err != nil {
		t.Fatal(err)
	}
	m, _ := New()
	if got, err := m.File(p); err != nil || got != "regular file, no read permission" {
		t.Errorf("File: %q, %v", got, err)
	}
	if got, err := m.WithFlags(Error).File(p); got != "" || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Error flag: %q, %v; want an fs.ErrPermission error", got, err)
	}
	if got, err := IdentifyFile(p); got != "" || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("IdentifyFile: %q, %v; want an fs.ErrPermission error", got, err)
	}
}
