package magic

import (
	"bytes"
	"compress/flate"
	"encoding/hex"
	"math/rand"
	"testing"
	"time"
)

// Samples of "hello world\nthis is text\n" in each format, with the output
// of file(1) 5.48 built with zlib, bzlib, liblzma, libzstd and lzlib (and
// gzip/uncompress/lz4 installed for the formats it hands to them).
var zSamples = []struct {
	name, hex, desc, mime string
}{
	{"gzip", "1f8b08087de6196b0003742e74787400cb48cdc9c95728cf2fca49e12ac9c82c5600a292d48a122e00510e4e7819000000",
		`ASCII text (gzip compressed data, was "t.txt", last modified: Wed Dec  9 23:38:37 2026, from Unix, original size modulo 2^32 25)`,
		"text/plain; charset=us-ascii compressed-encoding=application/gzip; charset=binary"},
	{"bzip2", "425a68393141592653591124e1eb00000451800010400006649cc0200021a9a19a648201a007c612b9a8d96a865e0f1707e2ee48a70a1202249c3d60",
		"ASCII text (bzip2 compressed data, block size = 900k)",
		"text/plain; charset=us-ascii compressed-encoding=application/x-bzip2; charset=binary"},
	{"xz", "fd377a585a000004e6d6b44604c01d19210116000000000000000000e9d5863601001868656c6c6f20776f726c640a7468697320697320746578740a00000000dfa39af569ecf49e000139195190694a1fb6f37d010000000004595a",
		"ASCII text (XZ compressed data, checksum CRC64)",
		"text/plain; charset=us-ascii compressed-encoding=application/x-xz; charset=binary"},
	{"lzma", "5d00008000ffffffffffffffff00341949ee8de917893a335ffcaf4578595685b941726f3b2643dfdb9fffd91bc000",
		"ASCII text (LZMA compressed data, streamed)",
		"text/plain; charset=us-ascii compressed-encoding=application/x-lzma; charset=binary"},
	{"lzip", "4c5a4950011700341949ee8de917893a335ffcaf4578595685b941726f3b2643dfdb9fffd91bc000510e4e7819000000000000003c00000000000000",
		"ASCII text (lzip compressed data, version: 1)",
		"text/plain; charset=us-ascii compressed-encoding=application/x-lzip; charset=binary"},
	{"lz4", "04224d186440a71900008068656c6c6f20776f726c640a7468697320697320746578740a000000007c213b4a",
		"ASCII text (LZ4 compressed data (v1.4+))",
		"text/plain; charset=us-ascii compressed-encoding=application/x-lz4; charset=binary"},
	{"compress", "1f9d9068cab061f306c49d3772d8905140074d9a39201e82a053060f1d05",
		// Upstream decodes compress(1) data twice (gzip and uncompress).
		"ASCII text (compress'd data 16 bits), ASCII text (compress'd data 16 bits)",
		"text/plain; charset=us-ascii compressed-encoding=application/x-compress; charset=binary; charset=us-ascii compressed-encoding=application/x-compress; charset=binary"},
	{"zstd", "28b52ffd2419c9000068656c6c6f20776f726c640a7468697320697320746578740a72e37ee9",
		"ASCII text (Zstandard compressed data (v0.8+), Dictionary ID: None)",
		"text/plain; charset=us-ascii compressed-encoding=application/zstd; charset=binary"},
	{"zlib", "789ccb48cdc9c95728cf2fca49e12ac9c82c5600a292d48a122e0079f1090a",
		"ASCII text (zlib compressed data)",
		"text/plain; charset=us-ascii compressed-encoding=application/zlib; charset=binary"},
	// Text that happens to look like a zlib header.
	{"zlib-false-positive", "785e68656c6c6f20776f726c640a",
		"ERROR:[zlib: invalid stored block lengths] (ASCII text)",
		"application/x-decompression-error-zlib-invalid-stored-block-lengths compressed-encoding=text/plain; charset=us-ascii"},
	{"zlib-dict", "486a2064696374696f6e6172793f00000000206d6f7265",
		"ERROR:[zlib: need dictionary] (zlib compressed data)",
		"application/x-decompression-error-zlib-need-dictionary compressed-encoding=application/zlib; charset=binary"},
	{"zlib-header-only", "789c",
		"empty (Non-ISO extended-ASCII text, with no line terminators)",
		"application/x-empty; charset=binary compressed-encoding=text/plain; charset=unknown-8bit"},
	{"frozen", "1f9e531e2fa37ca9ff1d45638c5f166285e1eb472e6425a8ab3c903dfeff607837f483a04bb01054cde8",
		"ERROR:[gzip: ] (frozen file 1.0 (or gzip 0.5))",
		"application/x-decompression-error-gzip- compressed-encoding=application/octet-stream; charset=binary"},
}

func TestCompress(t *testing.T) {
	desc, err := New(WithFlags(Compress), WithLocation(time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	mime := desc.WithFlags(Compress | Mime)
	for _, s := range zSamples {
		data, err := hex.DecodeString(s.hex)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := desc.Buffer(data); got != s.desc {
			t.Errorf("%s:\n got: %q\nwant: %q", s.name, got, s.desc)
		}
		if got, _ := mime.Buffer(data); got != s.mime {
			t.Errorf("%s (mime):\n got: %q\nwant: %q", s.name, got, s.mime)
		}
	}
}

func TestCompressFlags(t *testing.T) {
	data, _ := hex.DecodeString(zSamples[0].hex)
	m, err := New(WithFlags(CompressTransp))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Buffer(data); got != "ASCII text" {
		t.Errorf("CompressTransp: got %q", got)
	}
	if got, _ := m.WithFlags(Compress | MimeType).Buffer(data); got != "text/plain" {
		t.Errorf("Compress|MimeType: got %q", got)
	}
	if got, _ := m.WithFlags(0).Buffer(data); got == "ASCII text" || got[:4] != "gzip" {
		t.Errorf("without Compress: got %q", got)
	}
	if got, _ := m.WithFlags(Compress | NoCheckCompress).Buffer(data); got[:4] != "gzip" {
		t.Errorf("Compress|NoCheckCompress: got %q", got)
	}
}

// The inflater must agree with compress/flate on valid streams, including
// when output is limited or input is cut short.
func TestInflateMatchesFlate(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		src := make([]byte, rnd.Intn(100000))
		for j := range src {
			if rnd.Intn(4) == 0 {
				src[j] = byte(rnd.Intn(256))
			} else {
				src[j] = "abcdefgh\n"[rnd.Intn(9)]
			}
		}
		var buf bytes.Buffer
		w, _ := flate.NewWriter(&buf, rnd.Intn(10))
		w.Write(src)
		w.Close()
		comp := buf.Bytes()
		f := &inflater{in: comp, max: len(src) + 1}
		err := f.run(false)
		out, used := f.out, f.consumed()
		if err != nil || !bytes.Equal(out, src) || used != len(comp) {
			t.Fatalf("case %d: err %v, len %d/%d, used %d/%d", i, err, len(out), len(src), used, len(comp))
		}
		limit := rnd.Intn(len(src) + 1)
		out, err = zlibInflate(comp, limit, false)
		if err != nil || !bytes.Equal(out, src[:limit]) {
			t.Fatalf("case %d: limited output wrong (%v)", i, err)
		}
		out, err = zlibInflate(comp[:rnd.Intn(len(comp)+1)], len(src)+1, false)
		if err != nil || !bytes.Equal(out, src[:len(out)]) {
			t.Fatalf("case %d: truncated input gave wrong prefix (%v)", i, err)
		}
	}
}

// Truncating a compressed stream must yield a prefix of the data, never an
// error (the decoders upstream uses behave this way), except for a gzip
// header cut short, which upstream reports as "File too short".
func TestTruncatedStreamsYieldPrefix(t *testing.T) {
	want := []byte("hello world\nthis is text\n")
	for _, name := range []string{"xz", "lzma", "lzip", "gzip", "zlib", "lz4", "compress"} {
		var s []byte
		for _, z := range zSamples {
			if z.name == name {
				s, _ = hex.DecodeString(z.hex)
			}
		}
		for n := len(s); n > 0; n-- {
			for _, zm := range zMethods {
				if zm.check == nil && !bytes.HasPrefix(s[:n], []byte(zm.magic)) {
					continue
				}
				if zm.check != nil && (n < zm.minLen || !zm.check(s[:n])) {
					continue
				}
				out, st := zm.decode(nil, &zInput{buf: s[:n], max: 1 << 20, complete: false})
				if st == zErr && string(out) == "File too short" && name == "gzip" && n <= 16 {
					continue
				}
				if st == zErr {
					t.Errorf("%s cut at %d: error %q", name, n, out)
				} else if st == zOK && !bytes.HasPrefix(want, out) {
					t.Errorf("%s cut at %d: %q is not a prefix", name, n, out)
				}
			}
		}
	}
}

func FuzzDecompressors(f *testing.F) {
	for _, s := range zSamples {
		b, _ := hex.DecodeString(s.hex)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, zm := range zMethods {
			if zm.check != nil && len(data) < zm.minLen {
				continue
			}
			out, _ := zm.decode(nil, &zInput{buf: data, max: 1 << 16, complete: true})
			if len(out) > 1<<16 {
				t.Fatalf("%s: output %d exceeds limit", zm.prog, len(out))
			}
		}
	})
}
