package magic

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestUpstreamConformance runs the test corpus of the upstream file(1)
// project (synced into testdata/upstream by `make update-magic`).
func TestUpstreamConformance(t *testing.T) {
	files, err := filepath.Glob("testdata/upstream/*.testfile")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Skip("no upstream tests; run make update-magic")
	}
	sort.Strings(files)
	for _, tf := range files {
		base := strings.TrimSuffix(tf, ".testfile")
		name := filepath.Base(base)
		t.Run(name, func(t *testing.T) {
			want, err := os.ReadFile(base + ".result")
			if err != nil {
				t.Fatal(err)
			}
			want = bytes.TrimSuffix(want, []byte("\n"))
			opts := []Option{WithLocation(time.UTC)}
			magics, _ := filepath.Glob(base + "*.magic")
			if len(magics) > 0 {
				opts = append(opts, WithMagicFiles(magics...))
			}
			var flags Flags = Error
			if fl, err := os.ReadFile(base + ".flags"); err == nil {
				if bytes.Contains(fl, []byte("k")) {
					flags |= Continue
				}
			}
			opts = append(opts, WithFlags(flags))
			m, err := New(opts...)
			if err != nil {
				t.Fatal(err)
			}
			got, err := m.File(tf)
			if err != nil {
				t.Fatalf("error: %v", err)
			}
			if got != string(want) {
				t.Errorf("\n got: %q\nwant: %q", got, want)
			}
		})
	}
}

func TestEmbeddedDatabaseLoads(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range m.Warnings() {
		t.Logf("warning: %v", w)
	}
}
