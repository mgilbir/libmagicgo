// Copyright (c) Ian F. Darwin 1986-1995.
// Software written by Ian F. Darwin and others;
// maintained 1995-present by Christos Zoulas and others.
// Go port: see magic/COPYING for the upstream license (BSD-2-Clause).
//
// Port of compress.c: looking inside compressed files (file -z).
//
// Upstream decompresses with built-in libraries (zlib, bzlib, liblzma,
// libzstd, lzlib) where it was built with them, and otherwise runs an
// external program (gzip, uncompress, lz4, lrzip). This port never runs
// external programs. Formats that upstream decodes in-process are decoded
// the same way here; for the formats it hands to gzip and lz4, the
// in-process decoder emulates what those programs write to stdout and
// stderr, including how upstream turns their stderr into an error
// message. Formats with no decoder here (SCO LZH, pack, lrzip) are not
// looked into.

package magic

import (
	"bytes"
	"compress/bzip2"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"hash/crc64"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Results of a decompressor, as in compress.c.
const (
	zOK = iota
	zNoData
	zErr
)

// zMethod is an entry of compr[].
type zMethod struct {
	magic  string
	check  func([]byte) bool // used instead of magic when set
	minLen int
	// prog is methodname(): the name upstream puts in "ERROR:[prog: ...]".
	// It is the program (or library) upstream would use, which for the
	// rows it hands to gzip is "gzip" even when the data is not gzip.
	prog   string
	decode func(ms *matchState, z *zInput) ([]byte, int)
}

// zInput is what a decompressor gets: the buffer, the output limit, and
// whether the buffer holds the whole input. External programs read the
// whole file from its descriptor, so running out of buffer is only an
// end of input for them when the buffer is complete.
type zInput struct {
	buf      []byte
	max      int
	complete bool
}

// zComplete reports whether b holds all of the input, which is what the
// emulated external programs would read. Data from a regular file is
// incomplete when the file is larger than what was read; anything else is
// taken to be complete.
//
// TODO(C13): Buffer and Reader can truncate their data to bytesMax; once
// buffer records that, return false for it here too.
func zComplete(b *buffer) bool {
	return !(b.hasFile && b.regular && int64(len(b.fbuf)) < b.size)
}

var zMethods []zMethod

func init() {
	zMethods = []zMethod{
		{magic: "\037\235", prog: "gzip", decode: zLZW("gzip")},             // 0, compressed
		{magic: "\037\235", prog: "uncompress", decode: zLZW("uncompress")}, // 1, compressed
		{magic: "\037\213", prog: "zlib", decode: zGzip},                    // 2, gzipped
		{magic: "\037\236", prog: "gzip", decode: zFrozen},                  // 3, frozen
		{magic: "\037\240", prog: "gzip", decode: zNone},                    // 4, SCO LZH
		{magic: "\037\036", prog: "gzip", decode: zNone},                    // 5, packed
		{magic: "PK\003\004", prog: "gzip", decode: zPKZip},                 // 6, pkzipped
		{magic: "BZh", prog: "bzlib", decode: zBzip2},                       // 7, bzip2
		{magic: "LZIP", prog: "lzlib", decode: zLzip},                       // 8, lzip
		{magic: "\3757zXZ\000", prog: "xzlib", decode: zXZ},                 // 9, xz
		{magic: "LRZI", prog: "lrzip", decode: zNone},                       // 10, lrzip
		{magic: "\004\"M\030", prog: "lz4", decode: zLZ4},                   // 11, lz4
		{magic: "\x28\xB5\x2F\xFD", prog: "zstd", decode: zZstd},            // 12, zstd
		{check: lzmaCmp, minLen: 13, prog: "xzlib", decode: zLzma},          // 13, lzma
		{check: zlibCmp, minLen: 2, prog: "zlib", decode: zZlib},            // 14, zlib
	}
}

func zlibCmp(buf []byte) bool {
	if buf[0]&0xf != 8 || buf[0]&0x80 != 0 {
		return false
	}
	x := uint16(buf[0])<<8 | uint16(buf[1])
	return x%31 == 0
}

func lzmaCmp(buf []byte) bool {
	if buf[0] != 0x5d || buf[1] != 0 || buf[2] != 0 {
		return false
	}
	return buf[12] == 0 || buf[12] == 0xff
}

// zmagic is file_zmagic(). CompressTransp implies Compress (file -Z sets
// both).
func (ms *matchState) zmagic(b *buffer) int {
	zflags := ms.flags & (Compress | CompressTransp)
	if zflags == 0 {
		return 0
	}
	buf := b.fbuf
	in := &zInput{max: ms.m.bytesMax, complete: zComplete(b)}
	mime := ms.flags & Mime
	rv := 0
	defer func() { ms.flags |= zflags }()
	for _, zm := range zMethods {
		if zm.check != nil {
			if len(buf) < zm.minLen || !zm.check(buf) {
				continue
			}
		} else if !bytes.HasPrefix(buf, []byte(zm.magic)) {
			continue
		}
		in.buf = buf
		out, st := zm.decode(ms, in)
		if st == zNoData {
			continue
		}
		// Like upstream, the remaining methods are still tried (both
		// entries for compress(1) data match), but without recursion.
		ms.flags &^= Compress | CompressTransp
		if st == zErr {
			ms.decompressionError(zm.prog, out)
		} else {
			ms.fileBuffer(&buffer{fbuf: out})
		}
		rv = 1
		if zflags&CompressTransp != 0 {
			return rv
		}
		if mime != Mime && mime != 0 {
			return rv
		}
		if mime != 0 {
			ms.printf(" compressed-encoding=")
		} else {
			ms.printf(" (")
		}
		saved, savedOff := ms.out, ms.offset
		ms.out, ms.offset = nil, 0
		ms.fileBuffer(&buffer{fbuf: buf})
		rbuf := ms.out
		ms.out, ms.offset = saved, savedOff
		ms.printf(string(rbuf))
		if mime == 0 {
			ms.printf(")")
		}
	}
	return rv
}

// decompressionError is format_decompression_error().
func (ms *matchState) decompressionError(name string, msg []byte) {
	s := cstr(msg)
	if ms.flags&Mime == 0 {
		ms.printf("ERROR:[" + name + ": " + string(s) + "]")
		return
	}
	m := []byte(s)
	for i, c := range m {
		if !cIsAlnum(c) {
			m[i] = '-'
		}
	}
	ms.printf("application/x-decompression-error-" + name + "-" + string(m))
}

func zNone(*matchState, *zInput) ([]byte, int) { return nil, zNoData }

// zErrorf is makeerror().
func zErrorf(msg string) ([]byte, int) { return []byte(msg), zErr }

// zAvail reports whether n bytes are available at off in buf. Lengths,
// sizes and offsets read from the input are checked with it, as uint64,
// before they are converted to int or added to an index: the conversion
// is then exact even where int has 32 bits, and off+int(n) <= len(buf).
func zAvail(buf []byte, off int, n uint64) bool {
	return off >= 0 && off <= len(buf) && n <= uint64(len(buf)-off)
}

// --- built-in decompressors -------------------------------------------

const (
	gzFHCRC    = 0x02
	gzFEXTRA   = 0x04
	gzFNAME    = 0x08
	gzFCOMMENT = 0x10
)

// zGzip is uncompressgzipped().
func zGzip(_ *matchState, z *zInput) ([]byte, int) {
	old := z.buf
	n := len(old)
	if n < 4 {
		return zErrorf("File too short")
	}
	flg := old[3]
	start := 10
	if flg&gzFEXTRA != 0 {
		if start+1 >= n {
			return zErrorf("File too short")
		}
		xlen := uint64(old[start]) | uint64(old[start+1])<<8
		start += 2
		if !zAvail(old, start, xlen) {
			return zErrorf("File too short")
		}
		start += int(xlen)
	}
	if flg&gzFNAME != 0 {
		for start < n && old[start] != 0 {
			start++
		}
		start++
	}
	if flg&gzFCOMMENT != 0 {
		for start < n && old[start] != 0 {
			start++
		}
		start++
	}
	if flg&gzFHCRC != 0 {
		start += 2
	}
	if start >= n {
		return zErrorf("File too short")
	}
	return zInflate(old[start:], z.max, false)
}

// zZlib is uncompresszlib() with a zlib header.
func zZlib(_ *matchState, z *zInput) ([]byte, int) {
	return zInflate(z.buf, z.max, true)
}

func zInflate(in []byte, max int, hdr bool) ([]byte, int) {
	out, err := zlibInflate(in, max, hdr)
	if err != nil {
		return zErrorf(err.Error())
	}
	return out, zOK
}

// readLimited reads up to max bytes from r. Running out of input is not an
// error: the libraries upstream uses return what they decoded so far.
// short reports that r ended with io.ErrUnexpectedEOF.
func readLimited(r io.Reader, max int) (out []byte, short bool, err error) {
	out = make([]byte, 0, min(max, 64*1024))
	buf := make([]byte, 32*1024)
	for len(out) < max {
		n, err := r.Read(buf[:min(len(buf), max-len(out))])
		out = append(out, buf[:n]...)
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return out, true, nil
		}
		if errors.Is(err, io.EOF) {
			return out, false, nil
		}
		if err != nil {
			return out, false, err
		}
	}
	return out, false, nil
}

// zBzip2 is uncompressbzlib().
func zBzip2(_ *matchState, z *zInput) ([]byte, int) {
	const (
		bzDataError      = -4
		bzDataErrorMagic = -5
	)
	if len(z.buf) < 4 {
		return []byte{}, zOK
	}
	if z.buf[3] < '1' || z.buf[3] > '9' {
		return zErrorf("bunzip error " + strconv.Itoa(bzDataErrorMagic))
	}
	// Upstream makes a single BZ2_bzDecompress() call, which stops at
	// the end of the first stream (BZ_STREAM_END) and ignores whatever
	// follows. compress/bzip2 goes on to read concatenated streams, so it
	// is given the first stream only.
	in := z.buf
	if n := bzip2StreamEnd(in); n > 0 {
		in = in[:n]
	}
	out, _, err := readLimited(bzip2.NewReader(bytes.NewReader(in)), z.max)
	if err != nil {
		return zErrorf("bunzip error " + strconv.Itoa(bzDataError))
	}
	return out, zOK
}

// bzip2StreamEnd returns the length of the bzip2 stream at the start of b:
// the offset of the byte after its end-of-stream marker, its CRC and the
// padding to a byte boundary. It returns -1 when the stream does not end
// within b or when its structure cannot be followed (the decoder then
// reports what is wrong). Finding the end means walking every block:
// blocks are not byte aligned and carry no length, so each block's
// Huffman-coded symbols are read up to the end-of-block symbol. Nothing
// else is checked here (no CRCs, BWT or run lengths); the decoder does
// that on the stream this delimits. The work is linear in the input.
func bzip2StreamEnd(b []byte) int {
	const (
		blockMagic = 0x314159265359
		endMagic   = 0x177245385090
		maxGroups  = 6
		maxLen     = 20
		groupSize  = 50
	)
	if len(b) < 4 {
		return -1
	}
	pos := 32 // bit position, past "BZh" and the level digit
	nbits := uint64(len(b)) * 8
	bits := func(n uint) (uint64, bool) {
		if uint64(pos)+uint64(n) > nbits {
			return 0, false
		}
		var v uint64
		for i := uint(0); i < n; i++ {
			v = v<<1 | uint64(b[pos>>3]>>(7-pos&7)&1)
			pos++
		}
		return v, true
	}
	type table struct {
		count  [maxLen + 1]int
		symbol []int
	}
	var tables [maxGroups]table
	for {
		magic, ok := bits(48)
		if !ok {
			return -1
		}
		if magic == endMagic {
			if _, ok := bits(32); !ok {
				return -1
			}
			return (pos + 7) / 8
		}
		if magic != blockMagic {
			return -1
		}
		// CRC, randomised flag, origPtr.
		if _, ok := bits(32 + 1 + 24); !ok {
			return -1
		}
		used, ok := bits(16)
		if !ok {
			return -1
		}
		nInUse := 0
		for i := 0; i < 16; i++ {
			if used&(0x8000>>i) == 0 {
				continue
			}
			m, ok := bits(16)
			if !ok {
				return -1
			}
			for ; m != 0; m &= m - 1 {
				nInUse++
			}
		}
		if nInUse == 0 {
			return -1
		}
		alphaSize := nInUse + 2
		v, ok := bits(3)
		nGroups := int(v)
		if !ok || nGroups < 2 || nGroups > maxGroups {
			return -1
		}
		v, ok = bits(15)
		nSelectors := int(v)
		if !ok || nSelectors < 1 {
			return -1
		}
		// Selectors are move-to-front coded in unary.
		mtf := [maxGroups]byte{0, 1, 2, 3, 4, 5}
		selectors := make([]byte, nSelectors)
		for i := range selectors {
			j := 0
			for {
				c, ok := bits(1)
				if !ok {
					return -1
				}
				if c == 0 {
					break
				}
				if j++; j >= nGroups {
					return -1
				}
			}
			s := mtf[j]
			copy(mtf[1:j+1], mtf[:j])
			mtf[0] = s
			selectors[i] = s
		}
		// Code lengths, delta coded, then canonical codes.
		lens := make([]int, alphaSize)
		for t := 0; t < nGroups; t++ {
			v, ok := bits(5)
			if !ok {
				return -1
			}
			l := int(v)
			for i := range lens {
				for {
					if l < 1 || l > maxLen {
						return -1
					}
					c, ok := bits(1)
					if !ok {
						return -1
					}
					if c == 0 {
						break
					}
					if c, ok = bits(1); !ok {
						return -1
					}
					l += 1 - 2*int(c)
				}
				lens[i] = l
			}
			tb := &tables[t]
			tb.count = [maxLen + 1]int{}
			for _, l := range lens {
				tb.count[l]++
			}
			left := 1
			for l := 1; l <= maxLen; l++ {
				if left = left<<1 - tb.count[l]; left < 0 {
					return -1 // over-subscribed
				}
			}
			var offs [maxLen + 2]int
			for l := 1; l <= maxLen; l++ {
				offs[l+1] = offs[l] + tb.count[l]
			}
			tb.symbol = append(tb.symbol[:0], make([]int, alphaSize)...)
			for s, l := range lens {
				tb.symbol[offs[l]] = s
				offs[l]++
			}
		}
		// Symbols, 50 per selector, up to the end-of-block symbol.
		eob := alphaSize - 1
		for sel := 0; ; sel++ {
			if sel >= nSelectors {
				return -1
			}
			tb := &tables[selectors[sel]]
			for n := 0; n < groupSize; n++ {
				code, first, index, sym := 0, 0, 0, -1
				for l := 1; l <= maxLen; l++ {
					c, ok := bits(1)
					if !ok {
						return -1
					}
					code |= int(c)
					count := tb.count[l]
					if code >= first && code-first < count {
						sym = tb.symbol[index+code-first]
						break
					}
					index += count
					first = (first + count) << 1
					code <<= 1
				}
				if sym < 0 {
					return -1 // not a code of this table
				}
				if sym == eob {
					goto nextBlock
				}
			}
		}
	nextBlock:
	}
}

// liblzma return codes used in "unxz error %d".
const (
	lzmaFormatError  = 7
	lzmaOptionsError = 8
	lzmaDataError    = 9
)

// zXZ is uncompressxzlib() on .xz data (lzma_auto_decoder, single stream).
func zXZ(_ *matchState, z *zInput) ([]byte, int) {
	out, code := xzDecode(z.buf, z.max)
	if code != 0 {
		return zErrorf("unxz error " + strconv.Itoa(code))
	}
	return out, zOK
}

// xzDecode decodes one .xz stream like liblzma's stream decoder in a
// single lzma_code() call: blocks are decoded as far as the input goes,
// the sizes a block header declares bound its data, and the block checks,
// the index and the footer are verified when present. What follows the
// stream is ignored. It returns a liblzma error code, or 0.
func xzDecode(in []byte, limit int) ([]byte, int) {
	if len(in) < 12 {
		return nil, 0
	}
	if crc32.ChecksumIEEE(in[6:8]) != binary.LittleEndian.Uint32(in[8:]) {
		return nil, lzmaDataError
	}
	if in[6] != 0 || in[7]&0xf0 != 0 {
		return nil, lzmaOptionsError
	}
	check := in[7]
	checkSize := [16]int{0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64}[check]
	type record struct{ unpadded, size uint64 }
	var records []record
	var out []byte
	var d *lzmaDecoder
	pos := 12
	for {
		if pos >= len(in) {
			return out, 0
		}
		if in[pos] == 0 {
			break // index indicator
		}
		hsize := (int(in[pos]) + 1) * 4
		if pos+hsize > len(in) {
			return out, 0
		}
		h := in[pos : pos+hsize]
		if crc32.ChecksumIEEE(h[:hsize-4]) != binary.LittleEndian.Uint32(h[hsize-4:]) {
			return out, lzmaDataError
		}
		dict, csize, usize, ok := xzBlockHeader(h[:hsize-4])
		if !ok {
			return out, lzmaOptionsError
		}
		pos += hsize
		start := len(out)
		// liblzma's block decoder gives the LZMA2 decoder no more input
		// than the declared compressed size and no more output space
		// than the declared uncompressed size, and reports a data error
		// when the decoder needs more of either.
		data, cut := in[pos:], false
		if csize >= 0 && zAvail(data, 0, uint64(csize)) {
			data, cut = data[:int(csize)], true
		}
		if d == nil {
			d = newLZMADecoder()
		}
		var used int
		var ended bool
		var err error
		out, used, ended, err = d.decodeLZMA2(data, dict, out, limit, usize)
		if err != nil {
			return out, lzmaDataError
		}
		if len(out) >= limit {
			return out[:limit], 0
		}
		if !ended {
			if cut {
				return out, lzmaDataError
			}
			return out, 0
		}
		size := uint64(len(out) - start)
		if (csize >= 0 && uint64(csize) != uint64(used)) || (usize >= 0 && uint64(usize) != size) {
			return out, lzmaDataError
		}
		pos += used
		for pad := (hsize + used) % 4; pad != 0 && pad < 4; pad++ {
			if pos >= len(in) {
				return out, 0
			}
			if in[pos] != 0 {
				return out, lzmaDataError
			}
			pos++
		}
		if pos+checkSize > len(in) {
			return out, 0
		}
		if !xzCheck(check, out[start:], in[pos:pos+checkSize]) {
			return out, lzmaDataError
		}
		pos += checkSize
		records = append(records, record{uint64(hsize + used + checkSize), size})
	}
	// Index.
	ipos := pos
	pos++
	n, k := xzVLI(in[pos:])
	if k == 0 {
		return out, 0
	}
	if k < 0 || n != uint64(len(records)) {
		return out, lzmaDataError
	}
	pos += k
	for _, rec := range records {
		u, k := xzVLI(in[pos:])
		if k == 0 {
			return out, 0
		}
		if k < 0 || u != rec.unpadded {
			return out, lzmaDataError
		}
		pos += k
		v, k := xzVLI(in[pos:])
		if k == 0 {
			return out, 0
		}
		if k < 0 || v != rec.size {
			return out, lzmaDataError
		}
		pos += k
	}
	for (pos-ipos)%4 != 0 {
		if pos >= len(in) {
			return out, 0
		}
		if in[pos] != 0 {
			return out, lzmaDataError
		}
		pos++
	}
	if pos+4 > len(in) {
		return out, 0
	}
	if crc32.ChecksumIEEE(in[ipos:pos]) != binary.LittleEndian.Uint32(in[pos:]) {
		return out, lzmaDataError
	}
	indexSize := pos + 4 - ipos
	pos += 4
	// Footer.
	if pos+12 > len(in) {
		return out, 0
	}
	f := in[pos : pos+12]
	if string(f[10:]) != "YZ" ||
		crc32.ChecksumIEEE(f[4:10]) != binary.LittleEndian.Uint32(f) ||
		(uint64(binary.LittleEndian.Uint32(f[4:]))+1)*4 != uint64(indexSize) ||
		f[8] != in[6] || f[9] != in[7] {
		return out, lzmaDataError
	}
	return out, 0
}

// xzBlockHeader parses a block header (without its CRC). Only a single
// LZMA2 filter is supported.
func xzBlockHeader(h []byte) (dict uint32, csize, usize int64, ok bool) {
	flags := h[1]
	if flags&0x3c != 0 || flags&3 != 0 {
		return 0, 0, 0, false
	}
	p := 2
	csize, usize = -1, -1
	if flags&0x40 != 0 {
		v, k := xzVLI(h[p:])
		if k <= 0 || v == 0 {
			return 0, 0, 0, false
		}
		csize, p = int64(v), p+k
	}
	if flags&0x80 != 0 {
		v, k := xzVLI(h[p:])
		if k <= 0 {
			return 0, 0, 0, false
		}
		usize, p = int64(v), p+k
	}
	id, k := xzVLI(h[p:])
	if k <= 0 || id != 0x21 {
		return 0, 0, 0, false
	}
	p += k
	n, k := xzVLI(h[p:])
	if k <= 0 || n != 1 || p+k >= len(h) {
		return 0, 0, 0, false
	}
	p += k
	d := h[p]
	p++
	if d > 40 {
		return 0, 0, 0, false
	}
	for _, c := range h[p:] {
		if c != 0 {
			return 0, 0, 0, false
		}
	}
	if d == 40 {
		return math.MaxUint32, csize, usize, true
	}
	return uint32(2|d&1) << (d/2 + 11), csize, usize, true
}

// xzVLI decodes a variable-length integer. k is the number of bytes used,
// 0 when more input is needed, -1 when the encoding is invalid.
func xzVLI(b []byte) (v uint64, k int) {
	for i := 0; i < 9; i++ {
		if i >= len(b) {
			return 0, 0
		}
		c := b[i]
		v |= uint64(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			if c == 0 && i > 0 {
				return 0, -1
			}
			return v, i + 1
		}
	}
	return 0, -1
}

var crc64ECMA = crc64.MakeTable(crc64.ECMA)

// xzCheck verifies a block's check field. Check types liblzma does not
// know are not verified.
func xzCheck(typ byte, data, sum []byte) bool {
	switch typ {
	case 1:
		return crc32.ChecksumIEEE(data) == binary.LittleEndian.Uint32(sum)
	case 4:
		return crc64.Checksum(data, crc64ECMA) == binary.LittleEndian.Uint64(sum)
	case 10:
		h := sha256.Sum256(data)
		return bytes.Equal(h[:], sum)
	}
	return true
}

// zLzma is uncompressxzlib() on .lzma data: lzma_auto_decoder picks the
// "picky" lzma_alone decoder.
func zLzma(_ *matchState, z *zInput) ([]byte, int) {
	buf := z.buf
	dict := binary.LittleEndian.Uint32(buf[1:])
	// The picky header check: the dictionary size must be 2^n or
	// 2^n + 2^(n-1), and a known uncompressed size must be < 2^38.
	d := dict - 1
	d |= d >> 2
	d |= d >> 3
	d |= d >> 4
	d |= d >> 8
	d |= d >> 16
	d++
	if dict != math.MaxUint32 && d != dict {
		return zErrorf("unxz error " + strconv.Itoa(lzmaFormatError))
	}
	size := binary.LittleEndian.Uint64(buf[5:])
	if size != ^uint64(0) && size >= 1<<38 {
		return zErrorf("unxz error " + strconv.Itoa(lzmaFormatError))
	}
	// size < 2^38 or all ones (unknown): int64(size) is exact or -1.
	out, _, _, err := newLZMADecoder().decodeLZMA1(buf[13:], 3, 0, 2, dict, int64(size), nil, z.max, false)
	if err != nil {
		return zErrorf("unxz error " + strconv.Itoa(lzmaDataError))
	}
	return out, zOK
}

// zstdMaxWindow is libzstd's default window limit
// (ZSTD_WINDOWLOG_LIMIT_DEFAULT): larger windows are an error upstream.
const zstdMaxWindow = 1 << 27

// zZstd is uncompresszstd(): a single ZSTD_decompressStream() call, which
// decodes the first frame only (a skippable frame counts) and ignores what
// follows it.
func zZstd(_ *matchState, z *zInput) ([]byte, int) {
	f := zstdFirstFrame(z.buf, z.max)
	d, err := zstd.NewReader(bytes.NewReader(f.data),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(zstdMaxWindow))
	if err != nil {
		return zErrorf("zstd error " + strconv.Itoa(zstdErrorCode(err)))
	}
	defer d.Close()
	out, short, err := readLimited(d, z.max)
	if short && f.complete {
		// The decoder needed bytes that the frame's own block sizes
		// say are not part of it: the data is corrupt. (The decoder
		// reports some corrupt blocks as an unexpected end of input.)
		err = errors.New("corrupt")
	}
	if err != nil {
		return zErrorf("zstd error " + strconv.Itoa(zstdErrorCode(err)))
	}
	if short && len(out) < z.max {
		// libzstd hands out the bytes of a raw block as they arrive;
		// the decoder used here only hands out whole blocks.
		out = append(out, f.rawTail[:min(len(f.rawTail), z.max-len(out))]...)
	}
	return out, zOK
}

// zstdFrame is what zstdFirstFrame found.
type zstdFrame struct {
	data     []byte // the first frame, window lowered (maybe a copy)
	complete bool   // the frame's blocks are all present
	rawTail  []byte // the input ends in a raw block: its bytes so far
}

// zstdFirstFrame delimits the first frame of in by walking the frame and
// block headers (block sizes are in the clear), and lowers its window.
//
// The decoder allocates the window a frame declares as soon as it starts
// the frame, up to the 128 MiB that upstream accepts, so a 10-byte frame
// would cost 128 MiB. Only max bytes are read, and the decoder works a
// block (at most 128 KiB) at a time, so no position past max+128 KiB is
// ever decoded, and no back-reference from a decoded position can reach
// further than that: a window of max+256 KiB decodes those bytes exactly
// as the declared one would, including the errors for references before
// the start of the output. Windows above zstdMaxWindow are left alone so
// that they fail as upstream fails. The frame header has no checksum, so
// rewriting it is invisible to the decoder; in itself is not modified.
//
// The walk stops at the first thing it does not understand (an unknown
// magic number, a reserved block type, a block larger than the frame
// allows); data is then the whole input and the decoder reports the
// problem.
func zstdFirstFrame(in []byte, max int) zstdFrame {
	const (
		frameMagic  = 0xFD2FB528
		maxBlock    = 128 << 10
		singleSeg   = 0x20
		checksumFlg = 0x04
	)
	whole := zstdFrame{data: in, complete: true}
	if !zAvail(in, 0, 4) {
		return zstdFrame{data: in}
	}
	if magic := binary.LittleEndian.Uint32(in); magic&0xfffffff0 == 0x184D2A50 {
		// A skippable frame: its size follows the magic number.
		if !zAvail(in, 0, 8) {
			return zstdFrame{data: in}
		}
		n := uint64(binary.LittleEndian.Uint32(in[4:]))
		if !zAvail(in, 8, n) {
			return zstdFrame{data: in}
		}
		return zstdFrame{data: in[:8+int(n)], complete: true}
	} else if magic != frameMagic {
		return whole
	}
	if !zAvail(in, 0, 5) {
		return zstdFrame{data: in}
	}
	fhd := in[4]
	single := fhd&singleSeg != 0
	dictLen := [4]int{0, 1, 2, 4}[fhd&3]
	fcsLen := [4]int{0, 2, 4, 8}[fhd>>6]
	if single && fhd>>6 == 0 {
		fcsLen = 1
	}
	hlen := 5 + dictLen + fcsLen
	if !single {
		hlen++
	}
	if !zAvail(in, 0, uint64(hlen)) {
		return zstdFrame{data: in}
	}
	var window uint64
	if single {
		f := in[hlen-fcsLen : hlen]
		switch fcsLen {
		case 1:
			window = uint64(f[0])
		case 2:
			window = uint64(binary.LittleEndian.Uint16(f)) + 256
		case 4:
			window = uint64(binary.LittleEndian.Uint32(f))
		default:
			window = binary.LittleEndian.Uint64(f)
		}
	} else {
		window = zstdWindowSize(in[5])
	}
	blockMax := uint64(min(window, maxBlock))
	// Blocks: a 3-byte header (last flag, type, size), then the content:
	// size bytes, or one byte for an RLE block.
	q := hlen
	for {
		if !zAvail(in, q, 3) {
			return zstdLowerWindow(zstdFrame{data: in}, single, hlen, fcsLen, window, max)
		}
		bh := uint32(in[q]) | uint32(in[q+1])<<8 | uint32(in[q+2])<<16
		size := uint64(bh >> 3)
		n := size
		switch bh >> 1 & 3 {
		case 1:
			n = 1
		case 3:
			// A reserved block type.
			return zstdLowerWindow(whole, single, hlen, fcsLen, window, max)
		}
		if size > blockMax {
			return zstdLowerWindow(whole, single, hlen, fcsLen, window, max)
		}
		if !zAvail(in, q+3, n) {
			f := zstdFrame{data: in}
			if bh>>1&3 == 0 {
				f.rawTail = in[q+3:]
			}
			return zstdLowerWindow(f, single, hlen, fcsLen, window, max)
		}
		q += 3 + int(n) // advances by at least 3
		if bh&1 != 0 {
			break
		}
	}
	if fhd&checksumFlg != 0 {
		if !zAvail(in, q, 4) {
			// Every block is there but not the checksum. libzstd has
			// handed out all the blocks by then; the decoder used here
			// holds the last one back until it has checked the
			// checksum, so it gets the frame without one.
			d := append([]byte{}, in[:q]...)
			d[4] &^= checksumFlg
			return zstdLowerWindow(zstdFrame{data: d}, single, hlen, fcsLen, window, max)
		}
		q += 4
	}
	return zstdLowerWindow(zstdFrame{data: in[:q], complete: true}, single, hlen, fcsLen, window, max)
}

// zstdLowerWindow rewrites the header of the frame at the start of f.data
// to declare a window of max+256 KiB when it declares more (see
// zstdFirstFrame). A single-segment frame (whose window is its content
// size) loses that flag and gains a window descriptor after the header
// byte; its content size field keeps its length.
func zstdLowerWindow(f zstdFrame, single bool, hlen, fcsLen int, window uint64, max int) zstdFrame {
	need := uint64(max) + 2*(128<<10)
	if window <= need || window > zstdMaxWindow || (single && fcsLen < 4) {
		return f
	}
	in := f.data
	wd := zstdWindowDescriptor(need)
	var dst []byte
	if single {
		dst = make([]byte, 0, len(in)+1)
		dst = append(dst, in[:4]...)
		dst = append(dst, in[4]&^0x20, wd)
		dst = append(dst, in[5:]...)
	} else {
		dst = append([]byte{}, in...)
		dst[5] = wd
	}
	f.data = dst
	return f
}

// zstdWindowSize decodes a window descriptor.
func zstdWindowSize(wd byte) uint64 {
	base := uint64(1) << (10 + wd>>3)
	return base + base/8*uint64(wd&7)
}

// zstdWindowDescriptor is the smallest window descriptor for a window of
// at least n bytes (n < 2^41).
func zstdWindowDescriptor(n uint64) byte {
	for wd := 0; wd < 256; wd++ {
		if zstdWindowSize(byte(wd)) >= n {
			return byte(wd)
		}
	}
	return 0xff
}

// zstdErrorCode maps decoder errors to ZSTD_ErrorCode values.
func zstdErrorCode(err error) int {
	switch {
	case errors.Is(err, zstd.ErrMagicMismatch):
		return 10 // prefix_unknown
	case errors.Is(err, zstd.ErrWindowSizeExceeded), errors.Is(err, zstd.ErrDecoderSizeExceeded):
		// The decoder reports a single-segment frame whose window (its
		// content size) is too large as a size error.
		return 16 // frameParameter_windowTooLarge
	case errors.Is(err, zstd.ErrCRCMismatch):
		return 22 // checksum_wrong
	case errors.Is(err, zstd.ErrUnknownDictionary):
		return 32 // dictionary_wrong
	}
	return 20 // corruption_detected
}

// lzipMargin models lzlib without LZ_decompress_finish() (which upstream
// never calls): the decoder only starts a symbol while more than 10 input
// bytes are left (rd_min_available_bytes), so a truncated member yields a
// little less than everything. Calibrated against lzlib.
const lzipMargin = 11

// zLzip is uncompresslzlib(). lzip members are LZMA streams with fixed
// properties (lc=3, lp=0, pb=2), an end marker and a 20-byte trailer.
func zLzip(_ *matchState, z *zInput) ([]byte, int) {
	buf := z.buf
	var out []byte
	d := newLZMADecoder()
	for {
		// lzlib parses a member header only when the header and the
		// five bytes that start the range decoder are there (Lh_size +
		// 5); with fewer it waits for more input, and upstream stops.
		// So up to 10 bytes of anything may follow a member.
		if len(buf) < 6+5 {
			return out, zOK
		}
		if string(buf[:4]) != "LZIP" {
			return zErrorf("lzlib error: Header error")
		}
		code := buf[5]
		dict := uint32(1) << (code & 0x1f)
		if dict > 1<<12 {
			dict -= (dict / 16) * uint32(code>>5)
		}
		if buf[4] != 1 || code&0x1f < 12 || code&0x1f > 29 || dict < 1<<12 {
			return zErrorf("lzlib error: Data error")
		}
		start := len(out)
		var used int
		var ended bool
		var err error
		out, used, ended, err = d.decodeLZMA1(buf[6:], 3, 0, 2, dict, -1, out, z.max, true)
		if err != nil {
			return zErrorf("lzlib error: Data error")
		}
		if len(out) >= z.max || !ended {
			return out, zOK
		}
		member := out[start:]
		rest := buf[6+used:]
		if len(rest) < 20 {
			return out, zOK // trailer not available yet
		}
		crc := binary.LittleEndian.Uint32(rest)
		dsize := binary.LittleEndian.Uint64(rest[4:])
		msize := binary.LittleEndian.Uint64(rest[12:])
		if crc != crc32.ChecksumIEEE(member) || dsize != uint64(len(member)) ||
			msize != uint64(6+used+20) {
			return zErrorf("lzlib error: Data error")
		}
		buf = rest[20:]
		if len(buf) == 0 {
			return out, zOK
		}
	}
}

// --- emulation of external programs -----------------------------------

// externalError reproduces how uncompressbuf() reports a failing child:
// stderr is read into the buffer that already held r bytes of stdout,
// cut at r bytes, and passed through filter_error().
func externalError(stderr string, r int) ([]byte, int) {
	if len(stderr) > r {
		stderr = stderr[:r]
	}
	s := strings.TrimLeft(stderr, " \t\n\v\f\r")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, ';'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = strings.TrimLeft(s[i+1:], " \t\n\v\f\r")
	}
	if s != "" && s[0] >= 'a' && s[0] <= 'z' {
		s = string(s[0]-'a'+'A') + s[1:]
	}
	return zErrorf(s)
}

// gzipError is gzip_error() as seen through a pipe: "gzip: stdin: msg".
func gzipError(msg string, r int) ([]byte, int) {
	return externalError("gzip: stdin: "+msg+"\n", r)
}

// gzipWritten is how much of n output bytes GNU gzip has written when it
// stops: output goes out in whole buffers of size bufsz.
func gzipWritten(n, bufsz int) int {
	return n / bufsz * bufsz
}

// zLZW emulates "gzip -cdq" / "uncompress -c" on compress(1) data, using
// GNU gzip's unlzw() (including its code-group padding).
func zLZW(prog string) func(*matchState, *zInput) ([]byte, int) {
	return func(_ *matchState, z *zInput) ([]byte, int) {
		const outbufsiz = 16384
		out, err := unlzw(z.buf, z.max)
		if err != nil {
			r := gzipWritten(len(out), outbufsiz)
			if r >= z.max {
				return out[:z.max], zOK
			}
			return externalError(prog+": stdin: "+err.Error()+"\n", r)
		}
		return out, zOK
	}
}

type lzwError string

func (e lzwError) Error() string { return string(e) }

func unlzw(in []byte, limit int) ([]byte, error) {
	const (
		initBits  = 9
		blockMode = 0x80
		clear     = 256
	)
	if len(in) < 3 {
		return nil, nil
	}
	maxbits := int(in[2])
	block := maxbits&blockMode != 0
	maxbits &= 0x1f
	if maxbits > 16 {
		return nil, lzwError("compressed with " + strconv.Itoa(maxbits) + " bits, can only handle 16 bits")
	}
	maxmaxcode := 1 << maxbits
	data := in[3:]
	nbits := initBits
	maxcode := 1<<nbits - 1
	bitmask := 1<<nbits - 1
	oldcode := -1
	finchar := 0
	freeEnt := 256
	if block {
		freeEnt = 257
	}
	prefix := make([]uint16, 1<<16)
	suffix := make([]byte, 1<<16)
	for i := 0; i < 256; i++ {
		suffix[i] = byte(i)
	}
	stack := make([]byte, 0, 1<<16)
	var out []byte

	// Bit positions are int64: len(data)*8 overflows a 32-bit int for
	// inputs of 256 MiB and more.
	segStart := int64(0) // bit position where the current code width started
	posbits := int64(0)
	databits := int64(len(data)) * 8
	inbits := databits - int64(nbits-1)
	// skipGroup moves to the end of the current group of nbits codes, as
	// GNU gzip does when the code width changes. It never moves back, and
	// it moves forward unless no code of the group was read.
	skipGroup := func() {
		g := int64(nbits) * 8
		rel := posbits - segStart
		posbits = segStart + (rel - 1 + (g - (rel-1+g)%g))
		segStart = posbits
	}
	for posbits < inbits {
		if freeEnt > maxcode {
			// Bounded: nbits grows until maxcode >= maxmaxcode >= freeEnt.
			skipGroup()
			nbits++
			if nbits == maxbits {
				maxcode = maxmaxcode
			} else {
				maxcode = 1<<nbits - 1
			}
			bitmask = 1<<nbits - 1
			inbits = databits - int64(nbits-1)
			continue
		}
		p := int(posbits >> 3) // posbits < databits
		var w uint32
		for i := 0; i < 3 && p+i < len(data); i++ {
			w |= uint32(data[p+i]) << (8 * i)
		}
		code := int(w>>(posbits&7)) & bitmask
		posbits += int64(nbits)
		if oldcode == -1 {
			if code >= 256 {
				return out, lzwError("corrupt input.")
			}
			oldcode, finchar = code, code
			out = append(out, byte(code))
			if len(out) >= limit {
				return out[:limit], nil
			}
			continue
		}
		if code == clear && block {
			for i := range prefix[:256] {
				prefix[i] = 0
			}
			freeEnt = 256
			skipGroup() // a code was read: posbits moves forward
			nbits = initBits
			maxcode = 1<<nbits - 1
			bitmask = 1<<nbits - 1
			inbits = databits - int64(nbits-1)
			continue
		}
		incode := code
		stack = stack[:0]
		if code >= freeEnt {
			if code > freeEnt {
				return out, lzwError("corrupt input.")
			}
			stack = append(stack, byte(finchar))
			code = oldcode
		}
		for code >= 256 {
			stack = append(stack, suffix[code])
			code = int(prefix[code])
		}
		finchar = int(suffix[code])
		stack = append(stack, byte(finchar))
		for i := len(stack) - 1; i >= 0; i-- {
			out = append(out, stack[i])
		}
		if len(out) >= limit {
			return out[:limit], nil
		}
		if code = freeEnt; code < maxmaxcode {
			prefix[code] = uint16(oldcode)
			suffix[code] = byte(finchar)
			freeEnt = code + 1
		}
		oldcode = incode
	}
	return out, nil
}

// zFrozen emulates "gzip -cdq" on data starting with \037\236, which GNU
// gzip takes for an old gzip header.
func zFrozen(_ *matchState, z *zInput) ([]byte, int) {
	if len(z.buf) < 3 {
		return gzipError("unexpected end of file", 0)
	}
	if z.buf[2] != 8 {
		return gzipError("unknown method "+strconv.Itoa(int(z.buf[2]))+" -- not supported", 0)
	}
	// A deflate stream behind an old-style header: decode it like gzip.
	out, st := zGzip(nil, z)
	if st == zErr {
		return gzipError("invalid compressed data--format violated", 0)
	}
	return out, st
}

// zPKZip emulates "gzip -cdq" on a zip file: GNU gzip extracts the first
// entry if it is stored or deflated (check_zipfile() and unzip()).
func zPKZip(_ *matchState, z *zInput) ([]byte, int) {
	const (
		wsize  = 0x8000
		inbufz = 0x8000
	)
	h := z.buf
	insize := min(len(h), inbufz)
	if len(h) < 30 {
		return gzipError("not a valid zip file", 0)
	}
	pos := 30 + int(binary.LittleEndian.Uint16(h[26:])) + int(binary.LittleEndian.Uint16(h[28:]))
	if pos > insize {
		return gzipError("not a valid zip file", 0)
	}
	method := h[8]
	if method != 0 && method != 8 {
		return gzipError("first entry not deflated or stored -- use unzip", 0)
	}
	if h[6]&1 != 0 {
		return gzipError("encrypted file -- use unzip", 0)
	}
	extHeader := h[6]&8 != 0
	var origCRC, origLen uint32
	if !extHeader {
		origCRC = binary.LittleEndian.Uint32(h[14:])
		origLen = binary.LittleEndian.Uint32(h[22:])
	}
	var out []byte
	if method == 8 {
		f := &inflater{in: h[pos:], max: z.max}
		err := f.run(false)
		out = f.out
		switch err {
		case nil:
		case errInflateOutput:
			return out, zOK
		case errInflateInput:
			if !z.complete {
				return out, zOK
			}
			return zipError("unexpected end of file", gzipWritten(len(out), wsize), out, z.max)
		default:
			return zipError("invalid compressed data--format violated", gzipWritten(len(out), wsize), out, z.max)
		}
		pos += f.consumed()
	} else {
		n := binary.LittleEndian.Uint32(h[22:])
		if siz := binary.LittleEndian.Uint32(h[18:]); n != siz {
			return externalError("len "+strconv.FormatUint(uint64(n), 10)+", siz "+
				strconv.FormatUint(uint64(siz), 10)+"\n", 0)
		}
		if !zAvail(h, pos, uint64(n)) {
			out = h[pos:]
			if len(out) >= z.max {
				return out[:z.max], zOK
			}
			if !z.complete {
				return out, zOK
			}
			return zipError("unexpected end of file", gzipWritten(len(out), wsize), out, z.max)
		}
		end := pos + int(n)
		out = h[pos:end]
		if len(out) >= z.max {
			return out[:z.max], zOK
		}
		pos = end
	}
	if extHeader {
		if !zAvail(h, pos, 16) {
			if !z.complete {
				return out, zOK
			}
			return gzipError("unexpected end of file", len(out))
		}
		origCRC = binary.LittleEndian.Uint32(h[pos+4:])
		origLen = binary.LittleEndian.Uint32(h[pos+12:])
	}
	if origCRC != crc32.ChecksumIEEE(out) {
		return externalError("\ngzip: stdin: invalid compressed data--crc error\n", len(out))
	}
	if origLen != uint32(len(out)) {
		return externalError("\ngzip: stdin: invalid compressed data--length error\n", len(out))
	}
	return out, zOK
}

// zipError reports a gzip error after r bytes of output were written;
// upstream ignores errors once it has read its fill of output.
func zipError(msg string, r int, out []byte, max int) ([]byte, int) {
	if r >= max {
		return out[:max], zOK
	}
	return gzipError(msg, r)
}

// zLZ4 emulates "lz4 -cdq" (lz4 1.10+). Only what the program's output
// looks like to upstream is modelled: on a decoding error upstream sees no
// output; when the input ends early it sees everything decoded.
func zLZ4(_ *matchState, z *zInput) ([]byte, int) {
	out, err := lz4Decode(z.buf, z.max)
	switch {
	case err == nil:
		return out, zOK
	case len(out) >= z.max:
		return out[:z.max], zOK
	case err == errLZ4Incomplete:
		if !z.complete {
			return out, zOK
		}
		return externalError("Error 26 : LZ4F frame decoding could not complete: invalid frame \n", len(out))
	}
	return externalError("Error 34 : Decompression error : "+err.Error()+" \n", 0)
}

type lz4Error string

func (e lz4Error) Error() string { return string(e) }

const (
	errLZ4Incomplete  = lz4Error("incomplete")
	errLZ4FrameType   = lz4Error("ERROR_frameType_unknown")
	errLZ4Version     = lz4Error("ERROR_headerVersion_wrong")
	errLZ4Reserved    = lz4Error("ERROR_reservedFlag_set")
	errLZ4BlockSize   = lz4Error("ERROR_maxBlockSize_invalid")
	errLZ4HeaderSum   = lz4Error("ERROR_headerChecksum_invalid")
	errLZ4BlockSum    = lz4Error("ERROR_blockChecksum_invalid")
	errLZ4ContentSum  = lz4Error("ERROR_contentChecksum_invalid")
	errLZ4Failed      = lz4Error("ERROR_decompressionFailed")
	errLZ4FrameSize   = lz4Error("ERROR_frameSize_wrong")
	lz4FrameMagic     = 0x184D2204
	lz4SkippableMagic = 0x184D2A50
)

func lz4Decode(in []byte, limit int) ([]byte, error) {
	var out []byte
	for frames := 0; ; frames++ {
		if len(in) == 0 && frames > 0 {
			return out, nil
		}
		if len(in) < 4 {
			return out, errLZ4Incomplete
		}
		magic := binary.LittleEndian.Uint32(in)
		if magic&0xfffffff0 == lz4SkippableMagic {
			if len(in) < 8 {
				return out, errLZ4Incomplete
			}
			// n is checked as uint64 first: converted to a 32-bit int
			// it could be negative and make 8+n <= 0.
			n := uint64(binary.LittleEndian.Uint32(in[4:]))
			if !zAvail(in, 8, n) {
				return out, errLZ4Incomplete
			}
			in = in[8+int(n):] // advances by at least 8
			continue
		}
		if magic != lz4FrameMagic {
			return out, errLZ4FrameType
		}
		var err error
		out, in, err = lz4Frame(in[4:], out, limit)
		if err != nil || len(out) >= limit {
			return out, err
		}
	}
}

func lz4Frame(in, out []byte, limit int) ([]byte, []byte, error) {
	if len(in) < 2 {
		return out, nil, errLZ4Incomplete
	}
	flg, bd := in[0], in[1]
	if flg>>6 != 1 {
		return out, nil, errLZ4Version
	}
	if flg&0x02 != 0 {
		return out, nil, errLZ4Reserved
	}
	hlen := 3
	if flg&0x08 != 0 {
		hlen += 8
	}
	if flg&0x01 != 0 {
		hlen += 4
	}
	if len(in) < hlen {
		return out, nil, errLZ4Incomplete
	}
	if bd&0x80 != 0 {
		return out, nil, errLZ4Reserved
	}
	bsid := bd >> 4 & 7
	if bsid < 4 {
		return out, nil, errLZ4BlockSize
	}
	if bd&0x0f != 0 {
		return out, nil, errLZ4Reserved
	}
	if byte(xxh32(in[:hlen-1], 0)>>8) != in[hlen-1] {
		return out, nil, errLZ4HeaderSum
	}
	var contentSize uint64
	if flg&0x08 != 0 {
		contentSize = binary.LittleEndian.Uint64(in[2:])
	}
	maxBlock := 1 << (8 + 2*uint(bsid))
	independent := flg&0x20 != 0
	blockSum := flg&0x10 != 0
	contentSum := flg&0x04 != 0
	in = in[hlen:]
	start := len(out)
	for {
		if len(in) < 4 {
			return out, nil, errLZ4Incomplete
		}
		bs := binary.LittleEndian.Uint32(in)
		in = in[4:]
		if bs == 0 {
			break
		}
		size := uint64(bs & 0x7fffffff)
		if size > uint64(maxBlock) {
			return out, nil, errLZ4BlockSize
		}
		need := size
		if blockSum {
			need += 4
		}
		if !zAvail(in, 0, need) {
			return out, nil, errLZ4Incomplete
		}
		data := in[:size]
		if blockSum && xxh32(data, 0) != binary.LittleEndian.Uint32(in[size:]) {
			return out, nil, errLZ4BlockSum
		}
		in = in[need:]
		if bs&0x80000000 != 0 {
			out = append(out, data...)
		} else {
			// Linked blocks may refer back to earlier blocks of the
			// same frame, never to a previous frame.
			floor := start
			if independent {
				floor = len(out)
			}
			var err error
			if out, err = lz4Block(data, out, floor, len(out)+maxBlock); err != nil {
				return out, nil, err
			}
		}
		if len(out) >= limit {
			return out[:limit], in, nil
		}
	}
	if contentSum {
		if len(in) < 4 {
			return out, nil, errLZ4Incomplete
		}
		if xxh32(out[start:], 0) != binary.LittleEndian.Uint32(in) {
			return out, nil, errLZ4ContentSum
		}
		in = in[4:]
	}
	if flg&0x08 != 0 && contentSize != uint64(len(out)-start) {
		return out, nil, errLZ4FrameSize
	}
	return out, in, nil
}

// lz4Block decodes one LZ4 block, appending to out. Matches may reach back
// to floor; the block may not grow out beyond end.
//
// Lengths are sums of input bytes: at most 255*len(src)+19, which fits an
// int because a block is at most 4 MiB. They are compared with what is
// left rather than added to positions.
func lz4Block(src, out []byte, floor, end int) ([]byte, error) {
	i := 0
	for {
		if i >= len(src) {
			return out, errLZ4Failed
		}
		token := src[i]
		i++
		lit := int(token >> 4)
		if lit == 15 {
			for {
				if i >= len(src) {
					return out, errLZ4Failed
				}
				c := src[i]
				i++
				lit += int(c)
				if c != 255 {
					break
				}
			}
		}
		if lit > len(src)-i || lit > end-len(out) {
			return out, errLZ4Failed
		}
		out = append(out, src[i:i+lit]...)
		i += lit
		if i == len(src) {
			return out, nil
		}
		if len(src)-i < 2 {
			return out, errLZ4Failed
		}
		off := int(binary.LittleEndian.Uint16(src[i:]))
		i += 2
		ml := int(token&15) + 4
		if token&15 == 15 {
			for {
				if i >= len(src) {
					return out, errLZ4Failed
				}
				c := src[i]
				i++
				ml += int(c)
				if c != 255 {
					break
				}
			}
		}
		if off == 0 || len(out)-off < floor || ml > end-len(out) {
			return out, errLZ4Failed
		}
		for p := len(out) - off; ml > 0; ml-- {
			out = append(out, out[p])
			p++
		}
	}
}

// xxh32 is the 32-bit xxHash used by the LZ4 frame format.
func xxh32(b []byte, seed uint32) uint32 {
	const (
		p1 = 2654435761
		p2 = 2246822519
		p3 = 3266489917
		p4 = 668265263
		p5 = 374761393
	)
	rotl := func(x uint32, r uint) uint32 { return x<<r | x>>(32-r) }
	n := len(b)
	var h uint32
	if n >= 16 {
		v1 := seed + p1 + p2
		v2 := seed + p2
		v3 := seed
		v4 := seed - p1
		for len(b) >= 16 {
			v1 = rotl(v1+binary.LittleEndian.Uint32(b)*p2, 13) * p1
			v2 = rotl(v2+binary.LittleEndian.Uint32(b[4:])*p2, 13) * p1
			v3 = rotl(v3+binary.LittleEndian.Uint32(b[8:])*p2, 13) * p1
			v4 = rotl(v4+binary.LittleEndian.Uint32(b[12:])*p2, 13) * p1
			b = b[16:]
		}
		h = rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)
	} else {
		h = seed + p5
	}
	h += uint32(n)
	for len(b) >= 4 {
		h = rotl(h+binary.LittleEndian.Uint32(b)*p3, 17) * p4
		b = b[4:]
	}
	for _, c := range b {
		h = rotl(h+uint32(c)*p5, 11) * p1
	}
	h ^= h >> 15
	h *= p2
	h ^= h >> 13
	h *= p3
	h ^= h >> 16
	return h
}
