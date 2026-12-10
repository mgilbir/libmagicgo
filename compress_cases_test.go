package magic

import (
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// Expected results below were checked against the reference programs and
// libraries: xz/liblzma 5.8, lz4 1.10+, bzip2/libbz2 1.0.8, lzlib 1.16,
// libzstd and libmagic 5.48 (for the flag combinations).

const helloText = "hello world\nthis is text\n"

func zSample(t testing.TB, name string) []byte {
	t.Helper()
	for _, s := range zSamples {
		if s.name == name {
			b, err := hex.DecodeString(s.hex)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	t.Fatalf("no sample %q", name)
	return nil
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func zcat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func decodeWith(t *testing.T, decode func(*matchState, *zInput) ([]byte, int), data []byte, max int, complete bool) ([]byte, int) {
	t.Helper()
	out, st := decode(nil, &zInput{buf: data, max: max, complete: complete})
	if len(out) > max {
		t.Fatalf("output %d exceeds the limit %d", len(out), max)
	}
	return out, st
}

func wantOK(t *testing.T, name string, out []byte, st int, want string) {
	t.Helper()
	if st != zOK || string(out) != want {
		t.Errorf("%s: got (%q, %d), want (%q, OK)", name, out, st, want)
	}
}

func wantErr(t *testing.T, name string, out []byte, st int, want string) {
	t.Helper()
	if st != zErr || (want != "*" && string(out) != want) {
		t.Errorf("%s: got (%q, %d), want error %q", name, out, st, want)
	}
}

func TestZAvail(t *testing.T) {
	buf := make([]byte, 10)
	for _, c := range []struct {
		off  int
		n    uint64
		want bool
	}{
		{0, 0, true}, {0, 10, true}, {0, 11, false}, {10, 0, true}, {11, 0, false},
		{-1, 0, false}, {5, 5, true}, {5, 6, false},
		{0, math.MaxUint32, false}, {0, 0x80000000, false}, {0, 0xfffffff8, false},
		{0, math.MaxUint64, false}, {9, math.MaxUint64, false},
	} {
		if got := zAvail(buf, c.off, c.n); got != c.want {
			t.Errorf("zAvail(len 10, %d, %#x) = %v", c.off, c.n, got)
		}
	}
}

// zipLocal builds a local file header followed by data.
func zipLocal(method, flags uint16, crc, csize, usize uint32, name, extra string, data []byte) []byte {
	h := make([]byte, 30)
	copy(h, "PK\x03\x04")
	binary.LittleEndian.PutUint16(h[4:], 20)
	binary.LittleEndian.PutUint16(h[6:], flags)
	binary.LittleEndian.PutUint16(h[8:], method)
	binary.LittleEndian.PutUint32(h[14:], crc)
	binary.LittleEndian.PutUint32(h[18:], csize)
	binary.LittleEndian.PutUint32(h[22:], usize)
	binary.LittleEndian.PutUint16(h[26:], uint16(len(name)))
	binary.LittleEndian.PutUint16(h[28:], uint16(len(extra)))
	return zcat(h, []byte(name), []byte(extra), data)
}

func rawDeflate(t testing.TB, data []byte) []byte {
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, 6)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	w.Close()
	return b.Bytes()
}

// zip: GNU gzip extracts the first entry when it is stored or deflated.
func TestZipEntries(t *testing.T) {
	text := []byte(helloText)
	crc := crc32.ChecksumIEEE(text)
	def := rawDeflate(t, text)
	n := uint32(len(text))
	descriptor := zcat([]byte("PK\x07\x08"), binary.LittleEndian.AppendUint32(nil, crc),
		binary.LittleEndian.AppendUint32(nil, uint32(len(def))), binary.LittleEndian.AppendUint32(nil, n))
	more := []byte("PK\x01\x02 central directory follows")

	stored := zipLocal(0, 0, crc, n, n, "t.txt", "ex", zcat(text, more))
	out, st := decodeWith(t, zPKZip, stored, 1<<20, true)
	wantOK(t, "stored", out, st, helloText)
	out, st = decodeWith(t, zPKZip, stored, 5, true)
	wantOK(t, "stored, limited", out, st, helloText[:5])

	deflated := zipLocal(8, 0, crc, uint32(len(def)), n, "t.txt", "", zcat(def, more))
	out, st = decodeWith(t, zPKZip, deflated, 1<<20, true)
	wantOK(t, "deflated", out, st, helloText)

	withDescriptor := zipLocal(8, 8, 0, 0, 0, "t.txt", "", zcat(def, descriptor, more))
	out, st = decodeWith(t, zPKZip, withDescriptor, 1<<20, true)
	wantOK(t, "deflated with data descriptor", out, st, helloText)

	empty := zipLocal(0, 0, 0, 0, 0, "e", "", more)
	out, st = decodeWith(t, zPKZip, empty, 1<<20, true)
	wantOK(t, "zero-length stored", out, st, "")

	// Names and extra fields that run past the buffer.
	long := zipLocal(0, 0, crc, n, n, "t.txt", "", text)
	binary.LittleEndian.PutUint16(long[26:], 0xffff)
	binary.LittleEndian.PutUint16(long[28:], 0xffff)
	out, st = decodeWith(t, zPKZip, long, 1<<20, true)
	wantErr(t, "oversized name and extra", out, st, "")

	// C5: sizes of 2 GiB. On 32-bit platforms int(n) was negative.
	for _, size := range []uint32{0x7fffffff, 0x80000000, 0xfffffff0, 0xffffffff} {
		huge := zipLocal(0, 0, crc, size, size, "t.txt", "", text)
		out, st = decodeWith(t, zPKZip, huge, 1<<20, true)
		wantErr(t, fmt.Sprintf("stored size %#x, complete", size), out, st, "")
		out, st = decodeWith(t, zPKZip, huge, 1<<20, false)
		wantOK(t, fmt.Sprintf("stored size %#x, incomplete", size), out, st, helloText)
	}
	mismatch := zipLocal(0, 0, crc, 1, 0xffffffff, "t.txt", "", text)
	out, st = decodeWith(t, zPKZip, mismatch, 1<<20, true)
	wantErr(t, "stored sizes differ", out, st, "")

	// Truncated entries: an error only when the input is complete.
	for _, z := range [][]byte{stored, deflated} {
		cut := z[:30+5+5]
		out, st = decodeWith(t, zPKZip, cut, 1<<20, true)
		wantErr(t, "truncated, complete", out, st, "*")
		out, st = decodeWith(t, zPKZip, cut, 1<<20, false)
		if st != zOK || !strings.HasPrefix(helloText, string(out)) {
			t.Errorf("truncated, incomplete: got (%q, %d)", out, st)
		}
	}
	out, st = decodeWith(t, zPKZip, stored[:29], 1<<20, true)
	wantErr(t, "short header", out, st, "")

	enc := zipLocal(0, 1, crc, n, n, "t.txt", "", text)
	out, st = decodeWith(t, zPKZip, enc, 1<<20, true)
	wantErr(t, "encrypted", out, st, "")
	bz := zipLocal(12, 0, crc, n, n, "t.txt", "", text)
	out, st = decodeWith(t, zPKZip, bz, 1<<20, true)
	wantErr(t, "bzip2 method", out, st, "")
	badCRC := zipLocal(0, 0, crc^1, n, n, "t.txt", "", text)
	out, st = decodeWith(t, zPKZip, badCRC, 1<<20, true)
	wantErr(t, "crc", out, st, "*")

	m, err := New(WithFlags(Compress))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Buffer(stored); !strings.HasPrefix(got, "ASCII text (") {
		t.Errorf("Buffer(stored zip) = %q", got)
	}
	if got, _ := m.Buffer(zipLocal(0, 0, crc, 0x80000000, 0x80000000, "t.txt", "", text)); !strings.HasPrefix(got, "ERROR:[gzip: ]") {
		t.Errorf("Buffer(zip with 2 GiB stored entry) = %q", got)
	}
}

// lz4 frames: what "lz4 -cdq" writes.
func TestLZ4Frames(t *testing.T) {
	s := zSample(t, "lz4")
	out, st := decodeWith(t, zLZ4, zcat(s, s), 1<<20, true)
	wantOK(t, "two frames", out, st, helloText+helloText)

	skip := []byte{0x5f, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 'a', 'b', 'c'}
	out, st = decodeWith(t, zLZ4, zcat(skip, s, skip, s, skip), 1<<20, true)
	wantOK(t, "skippable frames", out, st, helloText+helloText)

	// C4: a skippable frame size near 2^32. On 32-bit platforms 8+n was
	// 0 (an endless loop) or negative (a panic).
	for _, n := range []uint32{0xfffffff8, 0xfffffff0, 0x80000000, 0x7ffffff8, 0xffffffff} {
		bad := zcat(s, []byte{0x50, 0x2a, 0x4d, 0x18}, binary.LittleEndian.AppendUint32(nil, n))
		out, st = decodeWith(t, zLZ4, bad, 1<<20, true)
		wantErr(t, fmt.Sprintf("skippable size %#x, complete", n), out, st, "*")
		out, st = decodeWith(t, zLZ4, bad, 1<<20, false)
		wantOK(t, fmt.Sprintf("skippable size %#x, incomplete", n), out, st, helloText)
	}

	// C26: linked blocks refer back within their frame only.
	frame1 := zcat(lz4FrameHeader(0x40, 0x40), []byte{13, 0, 0, 0, 0xc0}, []byte("SECRETDATA12"), []byte{0, 0, 0, 0})
	block2 := []byte{0x04, 12, 0, 0x50, 'h', 'e', 'l', 'l', 'o'}
	frame2 := zcat(lz4FrameHeader(0x40, 0x40), []byte{byte(len(block2)), 0, 0, 0}, block2, []byte{0, 0, 0, 0})
	out, st = decodeWith(t, zLZ4, zcat(frame1, frame2), 1<<20, true)
	wantErr(t, "match into the previous frame", out, st, "")
	// The same blocks in one frame are fine.
	one := zcat(lz4FrameHeader(0x40, 0x40), []byte{13, 0, 0, 0, 0xc0}, []byte("SECRETDATA12"),
		[]byte{byte(len(block2)), 0, 0, 0}, block2, []byte{0, 0, 0, 0})
	out, st = decodeWith(t, zLZ4, one, 1<<20, true)
	wantOK(t, "match into the previous block", out, st, "SECRETDATA12SECRETDAhello")
	// Independent blocks may not refer back at all.
	indep := zcat(lz4FrameHeader(0x60, 0x40), []byte{13, 0, 0, 0, 0xc0}, []byte("SECRETDATA12"),
		[]byte{byte(len(block2)), 0, 0, 0}, block2, []byte{0, 0, 0, 0})
	out, st = decodeWith(t, zLZ4, indep, 1<<20, true)
	wantErr(t, "independent blocks", out, st, "")
}

// bzip2: one BZ2_bzDecompress() call stops at the end of the first stream.
func TestBzip2Streams(t *testing.T) {
	s := zSample(t, "bzip2")
	second := mustHex("425a683931415926535984529094000005d180001040002e039c0020002200d0d040d0340504bd384f1e1e2ee48a70a12108a52128")
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"trailing zeros", zcat(s, make([]byte, 16))},
		{"trailing text", zcat(s, []byte("trailing garbage\n"))},
		{"two streams", zcat(s, second)},
		{"stream and a bad header", zcat(s, []byte("BZh9garbage"))},
		{"stream and a truncated stream", zcat(s, second[:20])},
	} {
		out, st := decodeWith(t, zBzip2, c.data, 1<<20, true)
		wantOK(t, c.name, out, st, helloText)
	}
	for n := range s {
		if got := bzip2StreamEnd(s[:n]); got != -1 {
			t.Errorf("bzip2StreamEnd(cut at %d) = %d", n, got)
		}
	}
	if got := bzip2StreamEnd(zcat(s, second)); got != len(s) {
		t.Errorf("bzip2StreamEnd(two streams) = %d, want %d", got, len(s))
	}
	multi := wcBzip2Blocks(4000)
	if got := bzip2StreamEnd(zcat(multi, s)); got != len(multi) {
		t.Errorf("bzip2StreamEnd(multi-block stream) = %d, want %d", got, len(multi))
	}
	// compress/bzip2 reads concatenated streams, which is why zBzip2
	// delimits the first one. If this changes, bzip2StreamEnd may no
	// longer be needed (but is still correct).
	both, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(zcat(s, second))))
	if err != nil || string(both) != helloText+"second stream\n" {
		t.Errorf("compress/bzip2 on two streams: %q, %v", both, err)
	}
}

// lzip members, as lzlib's decoder hands them out.
func TestLzipMembers(t *testing.T) {
	s := zSample(t, "lzip")
	second := mustHex("4c5a4950010c0039994891b1699607da1f9626254c8931b14cffff8ee8000036184b0e0e000000000000003300000000000000")
	out, st := decodeWith(t, zLzip, zcat(s, second), 1<<20, true)
	wantOK(t, "two members", out, st, helloText+"second member\n")
	out, st = decodeWith(t, zLzip, zcat(s, second), 30, true)
	wantOK(t, "two members, limited", out, st, (helloText + "second member\n")[:30])
	for n := 0; n <= len(second); n++ {
		out, st = decodeWith(t, zLzip, zcat(s, second[:n]), 1<<20, true)
		if st != zOK || !strings.HasPrefix(helloText+"second member\n", string(out)) || len(out) < len(helloText) {
			t.Errorf("second member cut at %d: (%q, %d)", n, out, st)
		}
	}
	// lzlib looks at what follows a member once 11 bytes are there.
	out, st = decodeWith(t, zLzip, zcat(s, []byte("XXXXXXXXXX")), 1<<20, true)
	wantOK(t, "10 bytes of trailing data", out, st, helloText)
	out, st = decodeWith(t, zLzip, zcat(s, []byte("XXXXXXXXXXX")), 1<<20, true)
	wantErr(t, "11 bytes of trailing data", out, st, "lzlib error: Header error")
	out, st = decodeWith(t, zLzip, zcat(s, []byte("LZIP\x02\x0c\x00\x00\x00\x00\x00")), 1<<20, true)
	wantErr(t, "bad version", out, st, "lzlib error: Data error")
	out, st = decodeWith(t, zLzip, zcat(s, []byte("LZIP\x02\x0c\x00\x00\x00\x00")), 1<<20, true)
	wantOK(t, "bad version, too short to be looked at", out, st, helloText)
}

// mbText is the content of xzMultiBlock.
func mbText() string {
	var b strings.Builder
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&b, "line %02d of a multi-block xz test\n", i)
	}
	return b.String()
}

// xz -T2 --block-size=400 --check=crc32: four blocks whose headers declare
// both sizes.
var xzMultiBlock = mustHex("fd377a585a0000016922de3603c04d9003210116000000008d728acfe0018f00455d00361a4a1f08a0263853e7b1f3cc181e5a50a0364d1ddaefcfdd7a8bdafe4abb6fdd7c71e4d3c9aff9c9b0cac2e1d479beafac767ad53a47906267b208df66b4431216e82e0000000000a789b1bb03c050900321011600000000d578da1de0018f00485d00100c42b61574d8b7558005bda1f29c3a49970b34da52469efc8b18778e36786816d864624d3597d0cf5e30ab18b449b1804de771a74b0ab3eb5487805ff60affdfae020517d45e0000b57359e403c04d9003210116000000008d728acfe0018f00455d00379980050f8dd685766cc86f974fef86c9296c67edd75d8813f1712b328da0f6efd8b3b0994351cdcfad6deccae6161c46011c4b4a6d36ab3feaa24d2374fcc28fb6c8a600000000003dea4bc803c038782101160000000000141399dbe0007700305d00101b4aa6dea2a7f30a5edd8ec3d6a35bf66158e8c24c98a8749312b0d609ce94d968e564a567021d31c0ea85bf2aa000004358b50800046190036490036190034c780000004ed9584a23d3545d040000000001595a")

func TestXZBlocks(t *testing.T) {
	text := mbText()
	out, st := decodeWith(t, zXZ, xzMultiBlock, 1<<20, true)
	wantOK(t, "multi-block", out, st, text)
	out, st = decodeWith(t, zXZ, zcat(xzMultiBlock, []byte("trailing")), 1<<20, true)
	wantOK(t, "multi-block, trailing data", out, st, text)
	for n := 0; n < len(xzMultiBlock); n += 7 {
		out, st = decodeWith(t, zXZ, xzMultiBlock[:n], 1<<20, true)
		if st != zOK || !strings.HasPrefix(text, string(out)) {
			t.Errorf("cut at %d: (%q, %d)", n, out, st)
		}
	}
	for limit := 0; limit <= len(text); limit += 37 {
		out, st = decodeWith(t, zXZ, xzMultiBlock, limit, true)
		wantOK(t, fmt.Sprintf("limit %d", limit), out, st, text[:limit])
	}

	// C24: the first chunk claims more data than the block header's
	// compressed size; xz: "Compressed data is corrupt".
	bad := bytes.Clone(xzMultiBlock)
	bad[12+16+3] |= 0x80
	out, st = decodeWith(t, zXZ, bad, 1<<20, true)
	wantErr(t, "chunk larger than the declared compressed size", out, st, "unxz error 9")
	// Declared sizes one too small: the data does not fit in them.
	for _, i := range []int{2, 3} { // compressed size, uncompressed size (low byte)
		bad := bytes.Clone(xzMultiBlock)
		bad[12+i]--
		binary.LittleEndian.PutUint32(bad[12+12:], crc32.ChecksumIEEE(bad[12:12+12]))
		out, st = decodeWith(t, zXZ, bad, 1<<20, true)
		wantErr(t, fmt.Sprintf("declared size byte %d too small", i), out, st, "unxz error 9")
	}

	// C25: an LZMA2 chunk whose packed size (4) is too small for the
	// range decoder, followed by more data; xz: "Compressed data is
	// corrupt".
	short := zcat(wcXZHeader(), []byte{0xe0, 0, 0, 0, 3, 0x5d, 0, 0, 0, 0}, []byte{0, 0, 0, 0, 0, 0, 0, 0})
	out, st = decodeWith(t, zXZ, short, 1<<20, true)
	wantErr(t, "LZMA2 chunk shorter than 5 bytes", out, st, "unxz error 9")
	// Cut inside that chunk it is still only truncated.
	out, st = decodeWith(t, zXZ, short[:len(wcXZHeader())+8], 1<<20, true)
	wantOK(t, "LZMA2 chunk header cut short", out, st, "")
}

func TestLZMAKnownSize(t *testing.T) {
	s := zSample(t, "lzma")
	known := bytes.Clone(s)
	binary.LittleEndian.PutUint64(known[5:], uint64(len(helloText)))
	out, st := decodeWith(t, zLzma, known, 1<<20, true)
	wantOK(t, "known size", out, st, helloText)
	for limit := 0; limit <= len(helloText); limit++ {
		out, st = decodeWith(t, zLzma, known, limit, true)
		wantOK(t, fmt.Sprintf("known size, limit %d", limit), out, st, helloText[:limit])
	}
	// A known size smaller than the data: the range decoder is not
	// finished, and no end marker follows; xz: corrupt.
	small := bytes.Clone(known)
	binary.LittleEndian.PutUint64(small[5:], 20)
	out, st = decodeWith(t, zLzma, small, 1<<20, true)
	wantErr(t, "known size too small", out, st, "unxz error 9")
	// A known size larger than the data: the end marker comes early.
	large := bytes.Clone(known)
	binary.LittleEndian.PutUint64(large[5:], 26)
	out, st = decodeWith(t, zLzma, large, 1<<20, true)
	wantErr(t, "known size too large", out, st, "unxz error 9")
	// Trailing data after the end marker is not looked at.
	out, st = decodeWith(t, zLzma, zcat(known, []byte("trailing")), 1<<20, true)
	wantOK(t, "known size, trailing data", out, st, helloText)

	// C27: matches that run past the limit are cut at the limit, with a
	// known size above it.
	abc := mustHex("5d00008000ffffffffffffffff00309888ad4b36ed2f807bfffff6b04000")
	binary.LittleEndian.PutUint64(abc[5:], 300)
	want := strings.Repeat("abc", 100)
	for limit := 0; limit <= 300; limit++ {
		out, st = decodeWith(t, zLzma, abc, limit, true)
		wantOK(t, fmt.Sprintf("abc, limit %d", limit), out, st, want[:limit])
		d := newLZMADecoder()
		out, _, _, err := d.decodeLZMA1(abc[13:], 3, 0, 2, 1<<16, 300, nil, limit, false)
		if err != nil || len(out) > limit {
			t.Fatalf("decodeLZMA1 limit %d: %d bytes, %v", limit, len(out), err)
		}
	}
}

func TestZstdFrames(t *testing.T) {
	s := zSample(t, "zstd")
	skip := []byte{0x50, 0x2a, 0x4d, 0x18, 2, 0, 0, 0, 'h', 'i'}
	for _, c := range []struct {
		name, want string
		data       []byte
	}{
		{"two frames: the first only", helloText, zcat(s, s)},
		{"trailing data", helloText, zcat(s, []byte("trailing garbage"))},
		{"skippable frame first: nothing", "", zcat(skip, s)},
		{"checksum cut off", helloText, s[:len(s)-2]},
		{"raw block cut short", helloText[:10], s[:9+10]},
	} {
		out, st := decodeWith(t, zZstd, c.data, 1<<20, true)
		wantOK(t, c.name, out, st, c.want)
	}
	bad := bytes.Clone(s)
	bad[len(bad)-1] ^= 1
	out, st := decodeWith(t, zZstd, bad, 1<<20, true)
	wantErr(t, "checksum", out, st, "zstd error 22")

	// Windows above upstream's limit are an error; below it, a frame
	// header asking for a large window costs no more than the output
	// limit allows.
	tooLarge := bytes.Clone(wcZstdWindow)
	tooLarge[5] = 0x90 // 2^28
	out, st = decodeWith(t, zZstd, tooLarge, 1<<20, true)
	wantErr(t, "window above 128 MiB", out, st, "zstd error 16")
	var alloc uint64
	_, alloc = measure(func() { decodeWith(t, zZstd, wcZstdWindow, 7<<20, true) })
	if alloc > 16<<20 {
		t.Errorf("a frame declaring a 128 MiB window allocated %d bytes", alloc)
	}
	// The same for a corrupt frame (a block larger than allowed) with a
	// 32 MiB window (found by FuzzDecompressors).
	corrupt := []byte("(\xb5/\xfd\x00x0\x00\x000000000000")
	_, alloc = measure(func() { decodeWith(t, zZstd, corrupt, 1<<16, true) })
	if alloc > 4<<20 {
		t.Errorf("a corrupt frame declaring a 32 MiB window allocated %d bytes", alloc)
	}

	// Lowering the window must not change what is decoded: frames with
	// a large window, with and without the single-segment flag, and
	// matches that reach far back.
	data := make([]byte, 600<<10)
	for i := range data {
		data[i] = byte(i*7 + i>>9)
	}
	copy(data[300<<10:], data[:200<<10])
	for _, single := range []bool{false, true} {
		enc, err := zstd.NewWriter(nil, zstd.WithWindowSize(4<<20), zstd.WithSingleSegment(single), zstd.WithEncoderConcurrency(1))
		if err != nil {
			t.Fatal(err)
		}
		frame := enc.EncodeAll(data, nil)
		enc.Close()
		for _, max := range []int{1000, 100 << 10, 400 << 10, len(data)} {
			out, st := decodeWith(t, zZstd, frame, max, true)
			if st != zOK || !bytes.Equal(out, data[:max]) {
				t.Errorf("single segment %v, limit %d: %d bytes, status %d", single, max, len(out), st)
			}
		}
	}
}

// Compress combined with flags that change what is printed, against
// libmagic 5.48 built with zlib and bzlib.
func TestCompressWithFlags(t *testing.T) {
	gz, bz, zl := zSample(t, "gzip"), zSample(t, "bzip2"), zSample(t, "zlib")
	for _, c := range []struct {
		flags      Flags
		gz, bz, zl string
	}{
		{Continue,
			`ASCII text (gzip compressed data, was "t.txt", last modified: Wed Dec  9 23:38:37 2026, from Unix\012- , original size modulo 2^32 25\012- data)`,
			`ASCII text (bzip2 compressed data, block size = 900k\012- data)`,
			`ASCII text (zlib compressed data\012- data)`},
		{Extension, `??? (gz/tgz/tpz/zabw/svgz/adz/kmy/xcfgz)`, `??? (bz2)`, `??? (???)`},
		{Apple, `UNKNUNKN (UNKNUNKN)`, `UNKNUNKN (UNKNUNKN)`, `UNKNUNKN (UNKNUNKN)`},
		{MimeEncoding, `us-ascii`, `us-ascii`, `us-ascii`},
		{MimeEncoding | Continue, `us-ascii`, `us-ascii`, `us-ascii`},
	} {
		m, err := New(WithFlags(Compress|c.flags), WithLocation(time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range []struct {
			name string
			data []byte
			want string
		}{{"gzip", gz, c.gz}, {"bzip2", bz, c.bz}, {"zlib", zl, c.zl}} {
			if got, err := m.Buffer(d.data); err != nil || got != d.want {
				t.Errorf("flags %#x, %s:\n got: %q (%v)\nwant: %q", c.flags, d.name, got, err, d.want)
			}
		}
	}
}

// Data cut at the read limit is incomplete whichever way it arrived: a
// Reader gives the result File gives for the same bytes and the same
// limit, not the error a complete but damaged stream would get.
func TestCompressTruncatedReaderMatchesFile(t *testing.T) {
	payload := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog.\n"), 4000)

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	// CreateRaw writes the sizes in the local header, as gzip needs them.
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name: "fox.txt", Method: zip.Store, CRC32: crc32.ChecksumIEEE(payload),
		CompressedSize64: uint64(len(payload)), UncompressedSize64: uint64(len(payload)),
	})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(payload)
	zw.Close()

	var gzBuf bytes.Buffer
	gw, _ := gzip.NewWriterLevel(&gzBuf, gzip.NoCompression)
	gw.Write(payload)
	gw.Close()

	const limit = 16 << 10
	m, err := New(WithFlags(Compress), WithBytesMax(limit))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"zip": zipBuf.Bytes(), "gzip": gzBuf.Bytes()} {
		if len(data) <= limit {
			t.Fatalf("%s: test data fits in the limit", name)
		}
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		fromFile, err := m.File(path)
		if err != nil {
			t.Fatal(err)
		}
		fromReader, err := m.Reader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if fromReader != fromFile {
			t.Errorf("%s:\n reader: %q\n file:   %q", name, fromReader, fromFile)
		}
		if strings.Contains(fromReader, "ERROR") {
			t.Errorf("%s: cut input reported as an error: %q", name, fromReader)
		}
	}
}
