package magic_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	magic "github.com/mgilbir/libmagicgo"
)

var png = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00")

func ExampleIdentifyBuffer() {
	desc, err := magic.IdentifyBuffer(png)
	if err != nil {
		panic(err)
	}
	fmt.Println(desc)
	// Output: PNG image data, 16 x 16, 8-bit/color RGBA, non-interlaced
}

func ExampleMIMEType() {
	mime, err := magic.MIMEType([]byte("%PDF-1.7\n"))
	if err != nil {
		panic(err)
	}
	fmt.Println(mime)
	// Output: application/pdf
}

// A Magic is created once and shared; flags choose what is reported.
func ExampleNew() {
	m, err := magic.New(magic.WithFlags(magic.Mime))
	if err != nil {
		panic(err)
	}
	s, err := m.Buffer([]byte("Hello, world\n"))
	if err != nil {
		panic(err)
	}
	fmt.Println(s)
	// Output: text/plain; charset=us-ascii
}

// A missing file is described in the result unless the Error flag is set.
// IdentifyFile and MIMETypeFile always set it.
func ExampleMagic_File() {
	missing := filepath.Join(os.TempDir(), "libmagicgo-example-missing")

	m, _ := magic.New()
	s, err := m.File(missing)
	fmt.Println(strings.HasPrefix(s, "cannot open"), err == nil)

	_, err = magic.IdentifyFile(missing)
	fmt.Println(errors.Is(err, os.ErrNotExist))
	// Output:
	// true true
	// true
}

// Your own rules can be used together with the embedded database. The
// options are listed in order of precedence.
func ExampleWithDefaultMagic() {
	rules := "0\tstring\tACME1\tAcme widget file, version 1\n" +
		"!:mime\tapplication/x-acme\n"
	m, err := magic.New(
		magic.WithMagicData("acme", []byte(rules)),
		magic.WithDefaultMagic(),
	)
	if err != nil {
		panic(err)
	}
	for _, data := range [][]byte{[]byte("ACME1 payload"), png} {
		s, _ := m.Buffer(data)
		fmt.Println(s)
	}
	// Output:
	// Acme widget file, version 1
	// PNG image data, 16 x 16, 8-bit/color RGBA, non-interlaced
}

// A magic file that does not parse is reported line by line.
func ExampleLoadError() {
	_, err := magic.New(magic.WithMagicData("broken", []byte("0 nosuchtype x description\n")))
	var le *magic.LoadError
	fmt.Println(errors.As(err, &le))
	fmt.Println(err)
	// Output:
	// true
	// magic: 1 error(s) in magic files; broken, 1: invalid magic line: type `nosuchtype x description' invalid
}

// The context variants stop a lookup that takes too long.
func ExampleMagic_BufferContext() {
	m, _ := magic.New()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	s, err := m.BufferContext(ctx, []byte("{\"a\": 1}\n"))
	fmt.Println(s, err)
	// Output: JSON text data <nil>
}
