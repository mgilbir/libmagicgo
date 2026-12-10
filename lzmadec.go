// Copyright (c) Ian F. Darwin 1986-1995.
// Software written by Ian F. Darwin and others;
// maintained 1995-present by Christos Zoulas and others.
// Part of the Go port of file(1); see magic/COPYING for the upstream
// license (BSD-2-Clause). This file is not a translation of upstream
// code: upstream calls liblzma and lzlib, and this is a decoder written to
// behave the same way.
//
// An LZMA/LZMA2 decoder for file -z, written from the LZMA specification
// (Igor Pavlov's public-domain LzmaSpec). It decodes symbol by symbol, so
// that on truncated input it produces exactly the data liblzma and lzlib
// produce before they run out of input, and it reports the same class of
// errors they do.

package magic

import "errors"

var (
	errLZMAInput = errors.New("lzma: need input")
	errLZMAData  = errors.New("lzma: data error")
)

const (
	lzmaNumStates     = 12
	lzmaPosBitsMax    = 4
	lzmaLenLow        = 3
	lzmaLenMid        = 3
	lzmaLenHigh       = 8
	lzmaEndPosModel   = 14
	lzmaNumFullDists  = 1 << (lzmaEndPosModel >> 1)
	lzmaNumAlignBits  = 4
	lzmaMatchMinLen   = 2
	lzmaProbInit      = 1 << 10
	lzmaNumLenToPosSt = 4
)

// lzmaRC is the range decoder.
type lzmaRC struct {
	in     []byte
	pos    int
	rng    uint32
	code   uint32
	margin int // lzlib: input bytes that must be left before a symbol
}

func (rc *lzmaRC) byte() (byte, error) {
	if rc.pos >= len(rc.in) {
		return 0, errLZMAInput
	}
	c := rc.in[rc.pos]
	rc.pos++
	return c, nil
}

// init reads the five initial bytes; the first must be zero.
func (rc *lzmaRC) init() error {
	if rc.pos+5 > len(rc.in) {
		return errLZMAInput
	}
	if rc.in[rc.pos] != 0 {
		return errLZMAData
	}
	rc.rng = 0xffffffff
	rc.code = 0
	for i := 1; i < 5; i++ {
		rc.code = rc.code<<8 | uint32(rc.in[rc.pos+i])
	}
	rc.pos += 5
	return nil
}

func (rc *lzmaRC) normalize() error {
	if rc.rng < 1<<24 {
		c, err := rc.byte()
		if err != nil {
			return err
		}
		rc.rng <<= 8
		rc.code = rc.code<<8 | uint32(c)
	}
	return nil
}

func (rc *lzmaRC) bit(p *uint16) (uint32, error) {
	if err := rc.normalize(); err != nil {
		return 0, err
	}
	bound := (rc.rng >> 11) * uint32(*p)
	if rc.code < bound {
		rc.rng = bound
		*p += (1<<11 - *p) >> 5
		return 0, nil
	}
	rc.rng -= bound
	rc.code -= bound
	*p -= *p >> 5
	return 1, nil
}

func (rc *lzmaRC) direct(n int) (uint32, error) {
	var res uint32
	for ; n > 0; n-- {
		if err := rc.normalize(); err != nil {
			return 0, err
		}
		rc.rng >>= 1
		rc.code -= rc.rng
		t := 0 - (rc.code >> 31)
		rc.code += rc.rng & t
		res = res<<1 + t + 1
	}
	return res, nil
}

func bitTree(rc *lzmaRC, probs []uint16, bits int) (uint32, error) {
	m := uint32(1)
	for i := 0; i < bits; i++ {
		b, err := rc.bit(&probs[m])
		if err != nil {
			return 0, err
		}
		m = m<<1 + b
	}
	return m - 1<<bits, nil
}

func bitTreeReverse(rc *lzmaRC, probs []uint16, bits int) (uint32, error) {
	m := uint32(1)
	var sym uint32
	for i := 0; i < bits; i++ {
		b, err := rc.bit(&probs[m])
		if err != nil {
			return 0, err
		}
		m = m<<1 + b
		sym |= b << i
	}
	return sym, nil
}

type lzmaLenDecoder struct {
	choice, choice2 uint16
	low             [1 << lzmaPosBitsMax][1 << lzmaLenLow]uint16
	mid             [1 << lzmaPosBitsMax][1 << lzmaLenMid]uint16
	high            [1 << lzmaLenHigh]uint16
}

func (l *lzmaLenDecoder) decode(rc *lzmaRC, posState uint32) (uint32, error) {
	b, err := rc.bit(&l.choice)
	if err != nil {
		return 0, err
	}
	if b == 0 {
		return bitTree(rc, l.low[posState][:], lzmaLenLow)
	}
	b, err = rc.bit(&l.choice2)
	if err != nil {
		return 0, err
	}
	if b == 0 {
		v, err := bitTree(rc, l.mid[posState][:], lzmaLenMid)
		return v + 1<<lzmaLenLow, err
	}
	v, err := bitTree(rc, l.high[:], lzmaLenHigh)
	return v + 1<<lzmaLenLow + 1<<lzmaLenMid, err
}

// lzmaLitMax is the size of the largest literal table: lc+lp <= 4 in
// every format decoded here (lzip and .lzma use lc=3, lp=0; LZMA2 checks).
const lzmaLitMax = 0x300 << 4

// Groups of probabilities, by the kind of symbol that updates them. A
// state reset only rewrites the groups used since the previous reset, and
// of the literal tables only the paths of the literals decoded since then,
// so that its cost is bounded by the work done since the previous reset
// instead of being a fixed ~15k writes. (An LZMA2 chunk of 11 bytes can
// reset the state.)
const (
	lzmaDirtyIsMatch = 1 << iota // any symbol
	lzmaDirtyRep                 // any match (isRep..isRep0L)
	lzmaDirtyMatch               // a new match: length and distance
	lzmaDirtyRepLen              // a repeated match: length
)

// lzmaLitLogMax bounds the literal log; past it a reset rewrites the
// whole literal table, which then costs about as much as replaying it.
const lzmaLitLogMax = 512

// lzmaDecoder holds the LZMA state. The output slice doubles as the
// dictionary; dictStart is where the current dictionary began (LZMA2
// dictionary resets, xz blocks, lzip members). One decoder is reused for
// all the blocks or members of an input.
type lzmaDecoder struct {
	lc, lp, pb uint
	dictSize   uint32
	dictStart  int

	out   []byte
	limit int

	literal []uint16 // litAll[:0x300<<(lc+lp)]
	litAll  [lzmaLitMax]uint16
	posSlot [lzmaNumLenToPosSt][1 << 6]uint16
	posDec  [1 + lzmaNumFullDists - lzmaEndPosModel]uint16
	align   [1 << lzmaNumAlignBits]uint16
	isMatch [lzmaNumStates << lzmaPosBitsMax]uint16
	isRep   [lzmaNumStates]uint16
	isRepG0 [lzmaNumStates]uint16
	isRepG1 [lzmaNumStates]uint16
	isRepG2 [lzmaNumStates]uint16
	isRep0L [lzmaNumStates << lzmaPosBitsMax]uint16
	lenDec  lzmaLenDecoder
	repLen  lzmaLenDecoder
	state   uint32
	rep     [4]uint32
	eosLen  uint32 // length field of the end marker

	dirty   uint8    // lzmaDirty* groups written since the last reset
	litLog  []uint16 // literals since the last reset: table<<9 | matched<<8 | byte
	litFull bool     // the literal log overflowed, or a literal was cut short
}

// lzmaPristine is a decoder whose probabilities are all initialised.
var lzmaPristine = func() *lzmaDecoder {
	d := &lzmaDecoder{}
	fill := func(p []uint16) {
		for i := range p {
			p[i] = lzmaProbInit
		}
	}
	fill(d.litAll[:])
	for i := range d.posSlot {
		fill(d.posSlot[i][:])
	}
	fill(d.posDec[:])
	fill(d.align[:])
	fill(d.isMatch[:])
	fill(d.isRep[:])
	fill(d.isRepG0[:])
	fill(d.isRepG1[:])
	fill(d.isRepG2[:])
	fill(d.isRep0L[:])
	for _, l := range []*lzmaLenDecoder{&d.lenDec, &d.repLen} {
		l.choice, l.choice2 = lzmaProbInit, lzmaProbInit
		for i := range l.low {
			fill(l.low[i][:])
			fill(l.mid[i][:])
		}
		fill(l.high[:])
	}
	return d
}()

// newLZMADecoder returns a decoder in the reset state.
func newLZMADecoder() *lzmaDecoder {
	d := new(lzmaDecoder)
	*d = *lzmaPristine
	d.litLog = make([]uint16, 0, lzmaLitLogMax)
	d.setProps(3, 0, 2)
	return d
}

// start begins a new stream (an xz block or an lzip/.lzma member)
// appended to out.
func (d *lzmaDecoder) start(dict uint32, out []byte, limit int) {
	d.dictSize = lzmaDictSize(dict)
	d.out = out
	d.dictStart = len(out)
	d.limit = limit
}

func (d *lzmaDecoder) setProps(lc, lp, pb uint) {
	d.lc, d.lp, d.pb = lc, lp, pb
	d.literal = d.litAll[:0x300<<(lc+lp)]
}

// resetState is the LZMA state reset. Its cost is proportional to what was
// decoded since the previous reset (see lzmaDirty*).
func (d *lzmaDecoder) resetState() {
	p := lzmaPristine
	if d.dirty&lzmaDirtyIsMatch != 0 {
		d.isMatch = p.isMatch
	}
	if d.dirty&lzmaDirtyRep != 0 {
		d.isRep, d.isRepG0, d.isRepG1, d.isRepG2 = p.isRep, p.isRepG0, p.isRepG1, p.isRepG2
		d.isRep0L = p.isRep0L
	}
	if d.dirty&lzmaDirtyMatch != 0 {
		d.lenDec = p.lenDec
		d.posSlot, d.posDec, d.align = p.posSlot, p.posDec, p.align
	}
	if d.dirty&lzmaDirtyRepLen != 0 {
		d.repLen = p.repLen
	}
	if d.litFull {
		d.litAll = p.litAll
	} else {
		// Reset every probability on the path of each logged literal,
		// in both the plain and the matched parts of its table (a
		// superset of what decoding the literal touched).
		for _, e := range d.litLog {
			probs := d.litAll[0x300*int(e>>9):]
			b := uint32(e & 0xff)
			matched := e&0x100 != 0
			sym := uint32(1)
			for i := 7; i >= 0; i-- {
				probs[sym] = lzmaProbInit
				if matched {
					probs[0x100+sym] = lzmaProbInit
					probs[0x200+sym] = lzmaProbInit
				}
				sym = sym<<1 | b>>uint(i)&1
			}
		}
	}
	d.litLog = d.litLog[:0]
	d.litFull = false
	d.dirty = 0
	d.state = 0
	d.rep = [4]uint32{}
}

// dictLen is how much of the dictionary is filled.
func (d *lzmaDecoder) dictLen() uint32 {
	n := len(d.out) - d.dictStart
	if uint64(n) > uint64(d.dictSize) {
		return d.dictSize
	}
	return uint32(n)
}

var errLZMAEnd = errors.New("lzma: end marker")
var errLZMALimit = errors.New("lzma: output limit")

// decodeLiteral decodes a literal with the table at lit.
func (d *lzmaDecoder) decodeLiteral(rc *lzmaRC, lit uint32, matched bool) (byte, error) {
	probs := d.literal[0x300*lit:]
	sym := uint32(1)
	if matched {
		match := uint32(d.out[len(d.out)-int(d.rep[0])-1])
		for sym < 0x100 {
			mb := match >> 7 & 1
			match <<= 1
			b, err := rc.bit(&probs[(1+mb)<<8+sym])
			if err != nil {
				return 0, err
			}
			sym = sym<<1 | b
			if mb != b {
				break
			}
		}
	}
	for sym < 0x100 {
		b, err := rc.bit(&probs[sym])
		if err != nil {
			return 0, err
		}
		sym = sym<<1 | b
	}
	return byte(sym), nil
}

// symbol decodes one LZMA symbol (a literal, a match or the end marker).
// Output is only appended once the whole symbol is decoded.
func (d *lzmaDecoder) symbol(rc *lzmaRC) error {
	if rc.margin > 0 && len(rc.in)-rc.pos < rc.margin {
		return errLZMAInput
	}
	if len(d.out) >= d.limit {
		return errLZMALimit
	}
	posState := uint32(len(d.out)-d.dictStart) & (1<<d.pb - 1)
	st := d.state
	d.dirty |= lzmaDirtyIsMatch
	b, err := rc.bit(&d.isMatch[st<<lzmaPosBitsMax+posState])
	if err != nil {
		return err
	}
	if b == 0 {
		prev := uint32(0)
		if len(d.out) > d.dictStart {
			prev = uint32(d.out[len(d.out)-1])
		}
		lit := (uint32(len(d.out)-d.dictStart)&(1<<d.lp-1))<<d.lc + prev>>(8-d.lc)
		c, err := d.decodeLiteral(rc, lit, st >= 7)
		if err != nil {
			d.litFull = true // the path is not known
			return err
		}
		if !d.litFull {
			if len(d.litLog) < lzmaLitLogMax {
				e := uint16(lit)<<9 | uint16(c)
				if st >= 7 {
					e |= 0x100
				}
				d.litLog = append(d.litLog, e)
			} else {
				d.litFull = true
			}
		}
		d.out = append(d.out, c)
		switch {
		case st < 4:
			d.state = 0
		case st < 10:
			d.state = st - 3
		default:
			d.state = st - 6
		}
		return nil
	}
	var length uint32
	rep := d.rep
	nextState := st
	d.dirty |= lzmaDirtyRep
	b, err = rc.bit(&d.isRep[st])
	if err != nil {
		return err
	}
	if b != 0 {
		if d.dictLen() == 0 {
			return errLZMAData
		}
		b, err = rc.bit(&d.isRepG0[st])
		if err != nil {
			return err
		}
		if b == 0 {
			b, err = rc.bit(&d.isRep0L[st<<lzmaPosBitsMax+posState])
			if err != nil {
				return err
			}
			if b == 0 {
				// Short rep: one byte from distance rep0.
				if st < 7 {
					d.state = 9
				} else {
					d.state = 11
				}
				d.out = append(d.out, d.out[len(d.out)-int(rep[0])-1])
				return nil
			}
		} else {
			var dist uint32
			b, err = rc.bit(&d.isRepG1[st])
			if err != nil {
				return err
			}
			if b == 0 {
				dist = rep[1]
			} else {
				b, err = rc.bit(&d.isRepG2[st])
				if err != nil {
					return err
				}
				if b == 0 {
					dist = rep[2]
				} else {
					dist = rep[3]
					rep[3] = rep[2]
				}
				rep[2] = rep[1]
			}
			rep[1] = rep[0]
			rep[0] = dist
		}
		d.dirty |= lzmaDirtyRepLen
		length, err = d.repLen.decode(rc, posState)
		if err != nil {
			return err
		}
		if st < 7 {
			nextState = 8
		} else {
			nextState = 11
		}
	} else {
		d.dirty |= lzmaDirtyMatch
		rep[3], rep[2], rep[1] = rep[2], rep[1], rep[0]
		length, err = d.lenDec.decode(rc, posState)
		if err != nil {
			return err
		}
		if st < 7 {
			nextState = 7
		} else {
			nextState = 10
		}
		lenState := min(length, lzmaNumLenToPosSt-1)
		slot, err := bitTree(rc, d.posSlot[lenState][:], 6)
		if err != nil {
			return err
		}
		dist := slot
		if slot >= 4 {
			nb := int(slot>>1) - 1
			dist = (2 | slot&1) << nb
			if slot < lzmaEndPosModel {
				v, err := bitTreeReverse(rc, d.posDec[dist-slot:], nb)
				if err != nil {
					return err
				}
				dist += v
			} else {
				v, err := rc.direct(nb - lzmaNumAlignBits)
				if err != nil {
					return err
				}
				dist += v << lzmaNumAlignBits
				v, err = bitTreeReverse(rc, d.align[:], lzmaNumAlignBits)
				if err != nil {
					return err
				}
				dist += v
			}
		}
		rep[0] = dist
		if dist == 0xffffffff {
			d.rep = rep
			d.state = nextState
			d.eosLen = length
			return errLZMAEnd
		}
	}
	length += lzmaMatchMinLen
	// rep[0] < dictLen() <= len(d.out): the conversions to int below
	// cannot overflow. (A short rep's rep[0] was checked when it was set,
	// and the dictionary only grows until the next state reset.)
	if rep[0] >= d.dictLen() {
		return errLZMAData
	}
	d.rep = rep
	d.state = nextState
	src := len(d.out) - int(rep[0]) - 1
	for ; length > 0; length-- {
		d.out = append(d.out, d.out[src])
		src++
	}
	return nil
}

// lzmaDictSize rounds a dictionary size like liblzma's LZ decoder.
func lzmaDictSize(n uint32) uint32 {
	if n < 4096 {
		n = 4096
	}
	if n > 0xffffffff-15 {
		return 0xffffffff
	}
	return (n + 15) &^ 15
}

// clip cuts the output at limit: the last match may run past it.
func (d *lzmaDecoder) clip(limit int) []byte {
	if len(d.out) > limit {
		return d.out[:limit]
	}
	return d.out
}

// decodeLZMA1 decodes a raw LZMA stream (as in .lzma and lzip files),
// appending to out; the result never grows beyond limit. size is the
// uncompressed size, or -1 if unknown (end marker needed). It returns the
// number of input bytes the stream took when it ended, whether it ended,
// and errLZMAData for corrupt data. With lzip set it behaves like lzlib:
// it stops when fewer than lzipMargin input bytes are left, and only
// accepts end markers with a zero length field.
func (d *lzmaDecoder) decodeLZMA1(in []byte, lc, lp, pb uint, dict uint32, size int64, out []byte, limit int, lzip bool) (_ []byte, used int, ended bool, err error) {
	d.start(dict, out, limit)
	d.setProps(lc, lp, pb)
	d.resetState()
	start := len(out)
	rc := &lzmaRC{in: in}
	if err := rc.init(); err != nil {
		if err == errLZMAInput {
			return d.out, 0, false, nil
		}
		return d.out, 0, false, err
	}
	if lzip {
		rc.margin = lzipMargin
	}
	for {
		// size is compared as an int64 before it is converted.
		if size >= 0 && int64(len(d.out)-start) >= size {
			if int64(len(d.out)-start) > size {
				// A match ran past the declared size: liblzma
				// reports it, unless its output buffer filled first.
				if int64(limit-start) >= size {
					return d.out[:start+int(size)], rc.pos, false, errLZMAData
				}
				return d.clip(limit), rc.pos, false, nil
			}
			if lzip || rc.code == 0 || len(d.out) >= limit {
				return d.clip(limit), rc.pos, true, nil
			}
			// The range decoder is not finished: liblzma then expects
			// an end marker after the declared size, and anything else
			// is corrupt.
			d.limit = len(d.out) + 1
			switch err := d.symbol(rc); err {
			case errLZMAEnd:
				if err := rc.normalize(); err != nil {
					return d.out, rc.pos, false, nil
				}
				if rc.code != 0 {
					return d.out, rc.pos, false, errLZMAData
				}
				return d.out, rc.pos, true, nil
			case errLZMAInput:
				return d.out, rc.pos, false, nil
			case nil:
				return d.out[:start+int(size)], rc.pos, false, errLZMAData
			default:
				return d.out, rc.pos, false, err
			}
		}
		err := d.symbol(rc)
		switch err {
		case nil:
		case errLZMAEnd:
			if err := rc.normalize(); err != nil {
				return d.clip(limit), rc.pos, false, nil
			}
			if lzip {
				if d.eosLen != 0 {
					return d.clip(limit), rc.pos, false, errLZMAData
				}
				return d.clip(limit), rc.pos, true, nil
			}
			if rc.code != 0 || (size >= 0 && int64(len(d.out)-start) != size) {
				return d.clip(limit), rc.pos, false, errLZMAData
			}
			return d.clip(limit), rc.pos, true, nil
		case errLZMAInput, errLZMALimit:
			return d.clip(limit), rc.pos, false, nil
		default:
			return d.clip(limit), rc.pos, false, err
		}
	}
}

// decodeLZMA2 decodes an LZMA2 stream (the data of an xz block) appending
// to out, like liblzma's lzma2 decoder behind its block decoder. The
// output never grows beyond limit, and reaching limit is not an error
// (upstream's output buffer is full). usize, when not negative, is the
// block's declared uncompressed size: having to write beyond it is a data
// error, as in liblzma. used is the number of bytes consumed when the
// stream ended; ended is false when the input ran out first.
func (d *lzmaDecoder) decodeLZMA2(in []byte, dict uint32, out []byte, limit int, usize int64) (_ []byte, used int, ended bool, err error) {
	d.start(dict, out, limit)
	// ulimit is where the block's output must end when that is before
	// limit; usize is compared as an int64 before it is converted.
	ulimit, bounded := limit, false
	if usize >= 0 && int64(limit-len(out)) > usize {
		ulimit, bounded = len(out)+int(usize), true
	}
	pos := 0
	needDictReset, needProps := true, true
	for {
		if len(d.out) >= limit {
			return d.clip(limit), pos, false, nil
		}
		if pos >= len(in) {
			return d.out, pos, false, nil
		}
		ctrl := in[pos]
		if ctrl == 0 {
			return d.out, pos + 1, true, nil
		}
		if ctrl >= 0xe0 || ctrl == 1 {
			needProps = true
			needDictReset = false
			d.dictStart = len(d.out)
		} else if needDictReset {
			return d.out, pos, false, errLZMAData
		}
		if ctrl < 0x80 {
			if ctrl > 2 {
				return d.out, pos, false, errLZMAData
			}
			if pos+3 > len(in) {
				return d.out, pos, false, nil
			}
			n := int(in[pos+1])<<8 | int(in[pos+2]) + 1
			pos += 3
			for ; n > 0; n-- {
				if pos >= len(in) {
					return d.out, pos, false, nil
				}
				if len(d.out) >= limit {
					return d.clip(limit), pos, false, nil
				}
				if bounded && len(d.out) >= ulimit {
					return d.out, pos, false, errLZMAData
				}
				d.out = append(d.out, in[pos])
				pos++
			}
			continue
		}
		hlen := 5
		reset := ctrl >> 5 & 3
		if reset >= 2 {
			hlen = 6
		}
		if pos+hlen > len(in) {
			return d.out, pos, false, nil
		}
		unpacked := (int(ctrl&0x1f)<<16 | int(in[pos+1])<<8 | int(in[pos+2])) + 1
		packed := (int(in[pos+3])<<8 | int(in[pos+4])) + 1
		switch reset {
		case 3, 2:
			p := int(in[pos+5])
			if p > (4*5+4)*9+8 {
				return d.out, pos, false, errLZMAData
			}
			lc, lp, pb := uint(p%9), uint(p/9%5), uint(p/45)
			if lc+lp > 4 {
				return d.out, pos, false, errLZMAData
			}
			d.setProps(lc, lp, pb)
			needProps = false
			d.resetState()
		case 1:
			if needProps {
				return d.out, pos, false, errLZMAData
			}
			d.resetState()
		default:
			if needProps {
				return d.out, pos, false, errLZMAData
			}
		}
		pos += hlen
		end := pos + packed
		rc := &lzmaRC{in: in[pos:min(end, len(in))]}
		if err := rc.init(); err != nil {
			if err == errLZMAInput && end > len(in) {
				return d.out, pos, false, nil
			}
			// The first byte is not zero, or the chunk is complete but
			// too short for the range decoder.
			return d.out, pos, false, errLZMAData
		}
		target := len(d.out) + unpacked
		d.limit = min(limit, ulimit)
		for len(d.out) < target {
			err := d.symbol(rc)
			switch err {
			case nil:
			case errLZMAInput:
				if end <= len(in) {
					// The chunk is complete but too short.
					return d.out, pos + rc.pos, false, errLZMAData
				}
				return d.out, pos + rc.pos, false, nil
			case errLZMALimit:
				if len(d.out) >= limit {
					return d.clip(limit), pos + rc.pos, false, nil
				}
				// The block's declared size is reached inside a
				// chunk: an error unless the input ends here.
				if pos+rc.pos < len(in) {
					return d.out, pos + rc.pos, false, errLZMAData
				}
				return d.out, pos + rc.pos, false, nil
			default:
				// End markers are not allowed in LZMA2.
				return d.clip(limit), pos + rc.pos, false, errLZMAData
			}
		}
		if len(d.out) > target {
			return d.clip(limit), pos + rc.pos, false, errLZMAData
		}
		if len(d.out) >= limit {
			return d.clip(limit), pos + rc.pos, false, nil
		}
		if bounded && len(d.out) > ulimit {
			return d.out, pos + rc.pos, false, errLZMAData
		}
		if end > len(in) {
			return d.out, len(in), false, nil
		}
		if err := rc.normalize(); err != nil || rc.code != 0 || rc.pos != packed {
			return d.out, pos + rc.pos, false, errLZMAData
		}
		pos = end
	}
}
