package magic

import (
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkBufferText(b *testing.B) {
	m, err := New()
	if err != nil {
		b.Fatal(err)
	}
	data := []byte("hello world\n")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := m.Buffer(data); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBufferPNG(b *testing.B) {
	m, err := New()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := m.Buffer(pngBytes); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFileSmall(b *testing.B) {
	m, err := New()
	if err != nil {
		b.Fatal(err)
	}
	p := filepath.Join(b.TempDir(), "small.txt")
	if err := os.WriteFile(p, []byte("hello world\n"), 0o644); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := m.File(p); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLoadEmbedded(b *testing.B) {
	for b.Loop() {
		if _, _, err := loadSource(source{fsys: embedded, root: "magic/Magdir", name: "magic"}); err != nil {
			b.Fatal(err)
		}
	}
}
