// Copyright (c) Ian F. Darwin 1986-1995.
// Software written by Ian F. Darwin and others;
// maintained 1995-present by Christos Zoulas and others.
// Part of the Go port of file(1); see magic/COPYING for the upstream
// license (BSD-2-Clause). This file is not a translation of upstream
// code: upstream calls zlib, and this is a decoder written to behave the
// same way.
//
// A deflate decoder that reproduces zlib's inflate() as libmagic uses it
// (single call, Z_SYNC_FLUSH, bounded output): the same validation order,
// the same error messages (strm->msg) and the same behaviour when input or
// output space runs out. Go's compress/flate cannot be used here because
// upstream prints zlib's error text, e.g. "ERROR:[zlib: invalid block type]".

package magic

import (
	"errors"
	"hash/adler32"
)

// errInflateInput signals that more input is needed; zlib then returns
// Z_OK with the output produced so far.
var errInflateInput = errors.New("inflate: need input")

// errInflateOutput signals that the output buffer is full.
var errInflateOutput = errors.New("inflate: output full")

// inflateError is a zlib data error; the text is zlib's strm->msg.
type inflateError string

func (e inflateError) Error() string { return string(e) }

type inflater struct {
	in   []byte
	pos  int // next input byte
	hold uint64
	bits uint
	out  []byte
	max  int

	// Tables of the current dynamic block, reused from block to block so
	// that a run of tiny blocks costs no allocation.
	clcode, lencode, distcode huffman
}

// need ensures n bits are available, like NEEDBITS().
// It fills the bit buffer with as many whole bytes as fit, which only
// changes how far ahead the input is read: it fails exactly when fewer
// than n bits are left, and consumed() gives back the unused bytes.
func (f *inflater) need(n uint) error {
	if f.bits >= n {
		return nil
	}
	for f.bits <= 56 && f.pos < len(f.in) {
		f.hold |= uint64(f.in[f.pos]) << f.bits
		f.pos++
		f.bits += 8
	}
	if f.bits < n {
		return errInflateInput
	}
	return nil
}

func (f *inflater) getBits(n uint) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if err := f.need(n); err != nil {
		return 0, err
	}
	v := uint32(f.hold & (1<<n - 1))
	f.dropBits(n)
	return v, nil
}

// dropBits discards n bits that need() made available (DROPBITS()).
func (f *inflater) dropBits(n uint) {
	f.hold >>= n
	f.bits -= n
}

// byteAlign discards bits up to a byte boundary (BYTEBITS()).
func (f *inflater) byteAlign() {
	f.hold >>= f.bits & 7
	f.bits -= f.bits & 7
}

// consumed reports how many input bytes were used, returning unused whole
// bytes in the bit buffer.
func (f *inflater) consumed() int {
	return f.pos - int(f.bits/8)
}

func (f *inflater) emit(c byte) error {
	if len(f.out) >= f.max {
		return errInflateOutput
	}
	f.out = append(f.out, c)
	return nil
}

// huffman is a canonical Huffman code. Codes that inflate_table() accepts
// as incomplete (a single code of length one, or no codes at all) decode
// an "invalid code" after one bit, as zlib's tables do.
type huffman struct {
	count  [16]int
	symbol [288]uint16 // symbols by code; 288 is the largest alphabet
	max    int
	empty  bool
}

const (
	tblCodes = iota
	tblLens
	tblDists
)

// buildHuffman builds h from code lengths (at most 288), mirroring
// inflate_table()'s checks; it returns false where zlib returns an error.
func buildHuffman(h *huffman, lengths []uint8, typ int) bool {
	h.count = [16]int{}
	h.empty = false
	for _, l := range lengths {
		if l != 0 { // count[0] is not used
			h.count[l]++
		}
	}
	max := 15
	for max >= 1 && h.count[max] == 0 {
		max--
	}
	h.max = max
	if max == 0 {
		h.empty = true
		return true
	}
	left := 1
	for l := 1; l <= 15; l++ {
		left <<= 1
		left -= h.count[l]
		if left < 0 {
			return false // over-subscribed
		}
	}
	if left > 0 && (typ == tblCodes || max != 1) {
		return false // incomplete
	}
	var offs [16]int
	for l := 1; l < 15; l++ {
		offs[l+1] = offs[l] + h.count[l]
	}
	for s, l := range lengths {
		if l != 0 {
			h.symbol[offs[l]] = uint16(s)
			offs[l]++
		}
	}
	return true
}

// decode returns the next symbol, or -1 for zlib's invalid-code marker.
func (f *inflater) decode(h *huffman) (int, error) {
	if h.empty {
		if err := f.need(1); err != nil {
			return 0, err
		}
		f.dropBits(1)
		return -1, nil
	}
	// Peek enough bits for the longest code (as zlib does via its table
	// lookups, which only need as many bits as the code actually has).
	code, first, index := 0, 0, 0
	for l := 1; l <= h.max; l++ {
		if err := f.need(uint(l)); err != nil {
			return 0, err
		}
		code |= int(f.hold>>(l-1)) & 1
		count := h.count[l]
		if code-count < first {
			f.dropBits(uint(l))
			return int(h.symbol[index+(code-first)]), nil
		}
		index += count
		first += count
		first <<= 1
		code <<= 1
	}
	// Incomplete single-bit code: the unused entry is invalid.
	f.dropBits(1)
	return -1, nil
}

var (
	lenBase  = [...]int{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258}
	lenExtra = [...]uint{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	distBase = [...]int{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577}
	distExtr = [...]uint{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
	clOrder  = [...]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

	fixedLen, fixedDist huffman
)

func init() {
	var l [288]uint8
	for i := range l {
		switch {
		case i < 144:
			l[i] = 8
		case i < 256:
			l[i] = 9
		case i < 280:
			l[i] = 7
		default:
			l[i] = 8
		}
	}
	buildHuffman(&fixedLen, l[:], tblLens)
	var d [32]uint8
	for i := range d {
		d[i] = 5
	}
	buildHuffman(&fixedDist, d[:], tblDists)
}

// codes decodes one compressed block's data.
func (f *inflater) codes(lencode, distcode *huffman) error {
	for {
		sym, err := f.decode(lencode)
		if err != nil {
			return err
		}
		switch {
		case sym < 0 || sym > 285:
			return inflateError("invalid literal/length code")
		case sym < 256:
			if err := f.emit(byte(sym)); err != nil {
				return err
			}
			continue
		case sym == 256:
			return nil
		}
		sym -= 257
		e, err := f.getBits(lenExtra[sym])
		if err != nil {
			return err
		}
		length := lenBase[sym] + int(e)
		dsym, err := f.decode(distcode)
		if err != nil {
			return err
		}
		if dsym < 0 || dsym > 29 {
			return inflateError("invalid distance code")
		}
		e, err = f.getBits(distExtr[dsym])
		if err != nil {
			return err
		}
		dist := distBase[dsym] + int(e)
		if dist > len(f.out) {
			return inflateError("invalid distance too far back")
		}
		for ; length > 0; length-- {
			if err := f.emit(f.out[len(f.out)-dist]); err != nil {
				return err
			}
		}
	}
}

func (f *inflater) stored() error {
	f.byteAlign()
	if err := f.need(32); err != nil {
		return err
	}
	v, _ := f.getBits(32)
	if v&0xffff != (v>>16)^0xffff {
		return inflateError("invalid stored block lengths")
	}
	n := int(v & 0xffff)
	// The bit buffer holds whole bytes here: give them back to the input
	// and copy from there.
	f.pos -= int(f.bits / 8)
	f.hold, f.bits = 0, 0
	for ; n > 0; n-- {
		if f.pos >= len(f.in) {
			return errInflateInput
		}
		if err := f.emit(f.in[f.pos]); err != nil {
			return err
		}
		f.pos++
	}
	return nil
}

func (f *inflater) dynamic() error {
	v, err := f.getBits(14)
	if err != nil {
		return err
	}
	nlen := int(v&0x1f) + 257
	ndist := int(v>>5&0x1f) + 1
	ncode := int(v>>10) + 4
	if nlen > 286 || ndist > 30 {
		return inflateError("too many length or distance symbols")
	}
	var lens [320]uint8
	for i := 0; i < ncode; i++ {
		b, err := f.getBits(3)
		if err != nil {
			return err
		}
		lens[clOrder[i]] = uint8(b)
	}
	if !buildHuffman(&f.clcode, lens[:19], tblCodes) {
		return inflateError("invalid code lengths set")
	}
	for i := range lens[:19] {
		lens[i] = 0
	}
	have := 0
	for have < nlen+ndist {
		sym, err := f.decode(&f.clcode)
		if err != nil {
			return err
		}
		if sym < 0 {
			// An empty code-lengths code: zlib reads one bit and takes
			// the invalid-code marker's value, 0.
			sym = 0
		}
		if sym < 16 {
			lens[have] = uint8(sym)
			have++
			continue
		}
		var l uint8
		var n int
		switch sym {
		case 16:
			b, err := f.getBits(2)
			if err != nil {
				return err
			}
			if have == 0 {
				return inflateError("invalid bit length repeat")
			}
			l = lens[have-1]
			n = 3 + int(b)
		case 17:
			b, err := f.getBits(3)
			if err != nil {
				return err
			}
			n = 3 + int(b)
		default:
			b, err := f.getBits(7)
			if err != nil {
				return err
			}
			n = 11 + int(b)
		}
		if have+n > nlen+ndist {
			return inflateError("invalid bit length repeat")
		}
		if l == 0 {
			// lens[19:] is still zero and lens[:19] was cleared.
			have += n
			continue
		}
		for ; n > 0; n-- {
			lens[have] = l
			have++
		}
	}
	if lens[256] == 0 {
		return inflateError("invalid code -- missing end-of-block")
	}
	if !buildHuffman(&f.lencode, lens[:nlen], tblLens) {
		return inflateError("invalid literal/lengths set")
	}
	if !buildHuffman(&f.distcode, lens[nlen:nlen+ndist], tblDists) {
		return inflateError("invalid distances set")
	}
	return f.codes(&f.lencode, &f.distcode)
}

// blocks decodes deflate blocks until the final one.
func (f *inflater) blocks() error {
	for {
		v, err := f.getBits(3)
		if err != nil {
			return err
		}
		last := v&1 != 0
		switch v >> 1 {
		case 0:
			err = f.stored()
		case 1:
			err = f.codes(&fixedLen, &fixedDist)
		case 2:
			err = f.dynamic()
		default:
			return inflateError("invalid block type")
		}
		if err != nil {
			return err
		}
		if last {
			return nil
		}
	}
}

// zlibInflate runs inflate over in with at most max bytes of output. With
// zlibHeader it expects a zlib (RFC 1950) wrapper, otherwise raw deflate.
// The returned error is nil when zlib would return Z_OK or Z_STREAM_END,
// an inflateError for data errors (strm->msg) or errNeedDict.
func zlibInflate(in []byte, max int, zlibHeader bool) ([]byte, error) {
	f := &inflater{in: in, max: max}
	err := f.run(zlibHeader)
	if err == errInflateInput || err == errInflateOutput {
		err = nil
	}
	return f.out, err
}

// errNeedDict is Z_NEED_DICT; zError() describes it as "need dictionary".
var errNeedDict = errors.New("need dictionary")

func (f *inflater) run(zlibHeader bool) error {
	if zlibHeader {
		if err := f.need(16); err != nil {
			return err
		}
		if ((f.hold&0xff)<<8+(f.hold>>8&0xff))%31 != 0 {
			return inflateError("incorrect header check")
		}
		if f.hold&0xf != 8 {
			return inflateError("unknown compression method")
		}
		if (f.hold>>4&0xf)+8 > 15 {
			return inflateError("invalid window size")
		}
		dict := f.hold&0x2000 != 0
		f.hold >>= 16
		f.bits -= 16
		if dict {
			if err := f.need(32); err != nil {
				return err
			}
			return errNeedDict
		}
	}
	if err := f.blocks(); err != nil {
		return err
	}
	if zlibHeader {
		f.byteAlign()
		v, err := f.getBits(32)
		if err != nil {
			return err
		}
		want := v>>24 | v>>8&0xff00 | v<<8&0xff0000 | v<<24
		if adler32.Checksum(f.out) != want {
			return inflateError("incorrect data check")
		}
	}
	return nil
}
