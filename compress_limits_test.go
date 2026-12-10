package magic

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// Worst-case inputs for the decompressors: each fills the default buffer
// size (7 MiB) with the cheapest unit of input that makes the decoder do a
// fixed amount of work (state resets, table builds, tiny members, frames
// or blocks), or with a header that asks for a large allocation.

const wcSize = 7 << 20

// bitWriter writes LSB-first bit streams (deflate, LZW).
type bitWriter struct {
	out  []byte
	acc  uint64
	nacc uint
}

func (w *bitWriter) bits(v uint64, n uint) {
	for i := uint(0); i < n; i++ {
		w.acc |= (v >> i & 1) << w.nacc
		w.nacc++
		if w.nacc == 8 {
			w.out = append(w.out, byte(w.acc))
			w.acc, w.nacc = 0, 0
		}
	}
}

func (w *bitWriter) flush() []byte {
	if w.nacc > 0 {
		w.out = append(w.out, byte(w.acc))
		w.acc, w.nacc = 0, 0
	}
	return w.out
}

// wcTinyDynamicBlocks is raw deflate made of empty, non-final dynamic
// Huffman blocks (about 12 bytes each, three table builds each).
func wcTinyDynamicBlocks(size int) []byte {
	w := &bitWriter{}
	for len(w.out) < size {
		w.bits(0, 1)  // not final
		w.bits(2, 2)  // dynamic
		w.bits(0, 5)  // HLIT: 257 codes
		w.bits(0, 5)  // HDIST: 1 code
		w.bits(14, 4) // HCLEN: 18 code length codes
		// Code length code: symbols 18 and 1 get length 1.
		for _, s := range clOrder[:18] {
			l := uint64(0)
			if s == 18 || s == 1 {
				l = 1
			}
			w.bits(l, 3)
		}
		// Canonical codes: symbol 1 -> 0, symbol 18 -> 1.
		w.bits(1, 1)
		w.bits(138-11, 7) // 138 zeros
		w.bits(1, 1)
		w.bits(118-11, 7) // 118 zeros (256 in total)
		w.bits(0, 1)      // length 1 for end-of-block
		w.bits(0, 1)      // length 1 for the distance code
		w.bits(0, 1)      // end of block
	}
	return w.flush()
}

func wcGzip(raw []byte) []byte {
	return append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}, raw...)
}

func wcZlib(raw []byte) []byte {
	return append([]byte{0x78, 0x9c}, raw...)
}

// wcLZWClears is compress(1) data that is almost only CLEAR codes, each in
// its own 9-byte code group.
func wcLZWClears(size int) []byte {
	b := []byte{0x1f, 0x9d, 0x90, 0x61, 0x00, 0x02, 0, 0, 0, 0, 0, 0}
	for len(b) < size {
		b = append(b, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0)
	}
	return b
}

// wcXZHeader is an xz stream header (check none) and one block header.
func wcXZHeader() []byte {
	b := []byte{0xfd, '7', 'z', 'X', 'Z', 0, 0, 0}
	b = binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(b[6:8]))
	return append(b, wcXZBlockHeader()...)
}

func wcXZBlockHeader() []byte {
	h := []byte{2, 0, 0x21, 1, 0, 0, 0, 0}
	return binary.LittleEndian.AppendUint32(h, crc32.ChecksumIEEE(h))
}

// wcLZMA2Resets is an xz block of 1-byte LZMA2 chunks that each reset the
// state (ctrl 0xa0, 11 bytes) or the state and properties (ctrl 0xc0, 12
// bytes).
func wcLZMA2Resets(size int, ctrl byte) []byte {
	b := wcXZHeader()
	b = append(b, 0xe0, 0, 0, 0, 5, 0x5d, 0, 0, 0, 0, 0, 0)
	for len(b) < size {
		if ctrl == 0xc0 {
			b = append(b, 0xc0, 0, 0, 0, 5, 0x5d, 0, 0, 0, 0, 0, 0)
		} else {
			b = append(b, 0xa0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0)
		}
	}
	return b
}

// lzmaRCEnc is an LZMA range encoder (as in the LZMA SDK), enough to
// build chunks with chosen symbols.
type lzmaRCEnc struct {
	low       uint64
	rng       uint32
	cache     byte
	cacheSize int
	out       []byte
}

func newLZMARCEnc() *lzmaRCEnc { return &lzmaRCEnc{rng: 0xffffffff, cacheSize: 1} }

func (e *lzmaRCEnc) shiftLow() {
	if uint32(e.low) < 0xff000000 || e.low>>32 != 0 {
		temp := e.cache
		for {
			e.out = append(e.out, temp+byte(e.low>>32))
			temp = 0xff
			if e.cacheSize--; e.cacheSize == 0 {
				break
			}
		}
		e.cache = byte(e.low >> 24)
	}
	e.cacheSize++
	e.low = e.low & 0x00ffffff << 8
}

func (e *lzmaRCEnc) bit(p *uint16, b uint32) {
	bound := (e.rng >> 11) * uint32(*p)
	if b == 0 {
		e.rng = bound
		*p += (1<<11 - *p) >> 5
	} else {
		e.low += uint64(bound)
		e.rng -= bound
		*p -= *p >> 5
	}
	for e.rng < 1<<24 {
		e.rng <<= 8
		e.shiftLow()
	}
}

func (e *lzmaRCEnc) tree(probs []uint16, bits int, v uint32) {
	m := uint32(1)
	for i := bits - 1; i >= 0; i-- {
		b := v >> uint(i) & 1
		e.bit(&probs[m], b)
		m = m<<1 | b
	}
}

func (e *lzmaRCEnc) flush() []byte {
	for i := 0; i < 5; i++ {
		e.shiftLow()
	}
	return e.out
}

// wcLZMA2MatchResets is an xz block of LZMA2 chunks that each reset the
// state and hold one new match (length 4, distance 1), so that each reset
// has to restore the match probabilities too.
func wcLZMA2MatchResets(size int) []byte {
	// After the first chunk's literal every chunk starts at a position
	// that is 1 mod 4: posState 1, state 0, length state 2.
	p := newLZMADecoder()
	e := newLZMARCEnc()
	e.bit(&p.isMatch[0<<lzmaPosBitsMax+1], 1)
	e.bit(&p.isRep[0], 0)
	e.bit(&p.lenDec.choice, 0)
	e.tree(p.lenDec.low[1][:], lzmaLenLow, 4-lzmaMatchMinLen)
	e.tree(p.posSlot[2][:], 6, 0)
	rc := e.flush()
	chunk := append([]byte{0xa0, 0, 3, 0, byte(len(rc) - 1)}, rc...)
	b := wcXZHeader()
	b = append(b, 0xe0, 0, 0, 0, 5, 0x5d, 0, 0, 0, 0, 0, 0)
	for len(b) < size {
		b = append(b, chunk...)
	}
	return b
}

// wcXZEmptyBlocks is an xz stream of empty blocks (16 bytes each).
func wcXZEmptyBlocks(size int) []byte {
	b := wcXZHeader()
	b = append(b, 0, 0, 0, 0)
	for len(b) < size {
		b = append(b, wcXZBlockHeader()...)
		b = append(b, 0, 0, 0, 0)
	}
	return b
}

// emptyLZMAStream is "xz --format=lzma" of nothing, without its header: a
// range coder start and an end marker.
var emptyLZMAStream, _ = hex.DecodeString("0083fffbffffc0000000")

// wcLzipMembers is a run of empty lzip members (36 bytes each).
func wcLzipMembers(size int) []byte {
	var m []byte
	m = append(m, "LZIP\x01\x0c"...)
	m = append(m, emptyLZMAStream...)
	m = binary.LittleEndian.AppendUint32(m, 0)
	m = binary.LittleEndian.AppendUint64(m, 0)
	m = binary.LittleEndian.AppendUint64(m, uint64(len(m)+8))
	var b []byte
	for len(b) < size {
		b = append(b, m...)
	}
	return b
}

func lz4FrameHeader(flg, bd byte) []byte {
	b := []byte{0x04, 0x22, 0x4d, 0x18, flg, bd}
	return append(b, byte(xxh32(b[4:6], 0)>>8))
}

// wcLZ4Frames is a run of empty LZ4 frames (11 bytes each).
func wcLZ4Frames(size int) []byte {
	var b []byte
	for len(b) < size {
		b = append(b, lz4FrameHeader(0x60, 0x70)...)
		b = append(b, 0, 0, 0, 0)
	}
	return b
}

// wcLZ4Skippable is one empty frame followed by empty skippable frames.
func wcLZ4Skippable(size int) []byte {
	b := append(lz4FrameHeader(0x60, 0x70), 0, 0, 0, 0)
	for len(b) < size {
		b = append(b, 0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0)
	}
	return b
}

// wcLZ4TinyBlocks is one linked-block frame of 1-byte compressed blocks.
func wcLZ4TinyBlocks(size int) []byte {
	b := lz4FrameHeader(0x40, 0x70)
	for len(b) < size-4 {
		b = append(b, 2, 0, 0, 0, 0x10, 'a')
	}
	return append(b, 0, 0, 0, 0)
}

var emptyZstdFrame, _ = hex.DecodeString("28b52ffd2000010000")

// wcZstdFrames is a run of empty zstd frames.
func wcZstdFrames(size int) []byte {
	var b []byte
	for len(b) < size {
		b = append(b, emptyZstdFrame...)
	}
	return b
}

// wcZstdSkippable is one empty frame followed by empty skippable frames.
func wcZstdSkippable(size int) []byte {
	b := append([]byte{}, emptyZstdFrame...)
	for len(b) < size {
		b = append(b, 0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0)
	}
	return b
}

// wcZstdTinyBlocks is one frame (1 MiB window) of empty raw blocks.
func wcZstdTinyBlocks(size int) []byte {
	b := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x50}
	for len(b) < size-3 {
		b = append(b, 0, 0, 0)
	}
	return append(b, 1, 0, 0)
}

// wcZstdWindow is a 10-byte frame that declares a 128 MiB window.
var wcZstdWindow = []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x88, 0x09, 0x00, 0x00, 0x41}

// bzip2 of "a" (block size 100k), one block.
var bzip2OneBlock, _ = hex.DecodeString("425a683131415926535919939b6b00000001002000200021184682ee48a70a120332736d60")

// wcBzip2Blocks repeats the block of bzip2OneBlock (it is not byte
// aligned) and ends the stream.
func wcBzip2Blocks(size int) []byte {
	src := bzip2OneBlock
	bit := func(i int) uint64 { return uint64(src[i/8]>>(7-i%8)) & 1 }
	// Find the end-of-stream magic.
	end := -1
	for i := len(src)*8 - 80; i >= 32; i-- {
		var v uint64
		for j := 0; j < 48; j++ {
			v = v<<1 | bit(i+j)
		}
		if v == 0x177245385090 {
			end = i
			break
		}
	}
	if end < 0 {
		panic("no bzip2 end marker")
	}
	out := []byte("BZh1")
	var acc uint64
	var nacc uint
	put := func(v uint64, n int) {
		for j := n - 1; j >= 0; j-- {
			acc = acc<<1 | v>>uint(j)&1
			nacc++
			if nacc == 8 {
				out = append(out, byte(acc))
				acc, nacc = 0, 0
			}
		}
	}
	blockCRC := binary.BigEndian.Uint32(src[10:])
	var streamCRC uint32
	for len(out) < size {
		for i := 32; i < end; i++ {
			put(bit(i), 1)
		}
		streamCRC = (streamCRC<<1 | streamCRC>>31) ^ blockCRC
	}
	put(0x177245385090, 48)
	put(uint64(streamCRC), 32)
	put(0, 7)
	return out
}

// wcZipStored is a zip whose stored first entry fills the input.
func wcZipStored(size int) []byte {
	n := size - 30
	data := bytes.Repeat([]byte("zipdata\n"), n/8+1)[:n]
	h := make([]byte, 30)
	copy(h, "PK\x03\x04")
	binary.LittleEndian.PutUint32(h[14:], crc32.ChecksumIEEE(data))
	binary.LittleEndian.PutUint32(h[18:], uint32(n))
	binary.LittleEndian.PutUint32(h[22:], uint32(n))
	return append(h, data...)
}

type wcCase struct {
	name string
	data func() []byte
}

var wcCases = []wcCase{
	{"gzip-tiny-dynamic-blocks", func() []byte { return wcGzip(wcTinyDynamicBlocks(wcSize - 10)) }},
	{"zlib-tiny-dynamic-blocks", func() []byte { return wcZlib(wcTinyDynamicBlocks(wcSize - 2)) }},
	{"compress-clears", func() []byte { return wcLZWClears(wcSize) }},
	{"xz-lzma2-state-resets", func() []byte { return wcLZMA2Resets(wcSize, 0xa0) }},
	{"xz-lzma2-prop-resets", func() []byte { return wcLZMA2Resets(wcSize, 0xc0) }},
	{"xz-lzma2-match-resets", func() []byte { return wcLZMA2MatchResets(wcSize) }},
	{"xz-empty-blocks", func() []byte { return wcXZEmptyBlocks(wcSize) }},
	{"lzip-empty-members", func() []byte { return wcLzipMembers(wcSize) }},
	{"lz4-empty-frames", func() []byte { return wcLZ4Frames(wcSize) }},
	{"lz4-skippable-frames", func() []byte { return wcLZ4Skippable(wcSize) }},
	{"lz4-tiny-blocks", func() []byte { return wcLZ4TinyBlocks(wcSize) }},
	{"zstd-empty-frames", func() []byte { return wcZstdFrames(wcSize) }},
	{"zstd-skippable-frames", func() []byte { return wcZstdSkippable(wcSize) }},
	{"zstd-large-window", func() []byte { return wcZstdWindow }},
	{"zstd-tiny-blocks", func() []byte { return wcZstdTinyBlocks(wcSize) }},
	{"bzip2-tiny-blocks", func() []byte { return wcBzip2Blocks(wcSize) }},
	{"zip-stored", func() []byte { return wcZipStored(wcSize) }},
}

// zDecodeFirst runs the first decompressor that accepts data, as zmagic
// does.
func zDecodeFirst(data []byte, max int, complete bool) (string, []byte, int) {
	for _, zm := range zMethods {
		if zm.check != nil {
			if len(data) < zm.minLen || !zm.check(data) {
				continue
			}
		} else if !bytes.HasPrefix(data, []byte(zm.magic)) {
			continue
		}
		out, st := zm.decode(nil, &zInput{buf: data, max: max, complete: complete})
		if st == zNoData {
			continue
		}
		return zm.prog, out, st
	}
	return "", nil, zNoData
}

// bestTime is how the tests compare a duration with a bound. The bound
// is about the work the code does, but wall time also measures the
// machine: the first read of a file just written (2.4 s for 258 reads on
// a Windows CI runner, against 3 ms elsewhere), a neighbour on a shared
// runner, a collection. So a duration over the bound is not a failure
// yet: the work is run again, twice at most, and the shortest run counts.
// Work that is really too slow is too slow every time; a run within the
// bound costs nothing extra.
func bestTime(d, bound time.Duration, again func() time.Duration) time.Duration {
	for i := 0; i < 2 && d > bound; i++ {
		d = min(d, again())
	}
	return d
}

// measure runs f and reports its duration and the bytes it allocated.
func measure(f func()) (time.Duration, uint64) {
	runtime.GC()
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	start := time.Now()
	f()
	d := time.Since(start)
	runtime.ReadMemStats(&b)
	return d, b.TotalAlloc - a.TotalAlloc
}

// Each worst-case input must decode within the output limit, in bounded
// time and with allocation proportional to input plus output.
func TestDecompressWorstCase(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	for _, c := range wcCases {
		data := c.data()
		var out []byte
		var st int
		var name string
		d, alloc := measure(func() { name, out, st = zDecodeFirst(data, wcSize, true) })
		if checkTime {
			d = bestTime(d, wcTimeBound, func() time.Duration {
				d, _ := measure(func() { zDecodeFirst(data, wcSize, true) })
				return d
			})
		}
		t.Logf("%-26s in %8d out %8d st %d %-10s %8.3fs alloc %6.1f MiB", c.name, len(data), len(out), st, name, d.Seconds(), float64(alloc)/(1<<20))
		if st == zNoData {
			t.Errorf("%s: no decoder took the input", c.name)
		}
		if st == zOK && len(out) > wcSize {
			t.Errorf("%s: output %d exceeds the limit", c.name, len(out))
		}
		// Output buffers grow by doubling: allow a few times the input
		// and the output limit.
		if budget := uint64(4*len(data) + 4*wcSize + 16<<20); alloc > budget {
			t.Errorf("%s: allocated %d bytes, budget %d", c.name, alloc, budget)
		}
		if checkTime && d > wcTimeBound {
			t.Errorf("%s: took %v, bound %v", c.name, d, wcTimeBound)
		}
	}
}

// wcTimeBound is generous: the decoders take well under a second on a
// laptop; the bound only catches super-linear or per-unit blowups. It is
// not checked under the race detector, on 32-bit platforms (which are
// mostly tested under emulation) or when LIBMAGICGO_NO_TIME_BOUNDS is set.
const wcTimeBound = 3 * time.Second

var checkTime = !raceEnabled && strconv.IntSize == 64 && os.Getenv("LIBMAGICGO_NO_TIME_BOUNDS") == ""

func TestBestTime(t *testing.T) {
	const bound = time.Second
	runs := 0
	slow := func() time.Duration { runs++; return 3 * time.Second }
	if d := bestTime(2*time.Second, bound, slow); d != 2*time.Second || runs != 2 {
		t.Errorf("always slow: %v after %d more runs; want 2s after 2", d, runs)
	}
	runs = 0
	fast := func() time.Duration { runs++; return time.Millisecond }
	if d := bestTime(2*time.Second, bound, fast); d != time.Millisecond || runs != 1 {
		t.Errorf("slow once: %v after %d more runs; want 1ms after 1", d, runs)
	}
	runs = 0
	if d := bestTime(time.Millisecond, bound, fast); d != time.Millisecond || runs != 0 {
		t.Errorf("within the bound: %v after %d more runs; want no more runs", d, runs)
	}
}
