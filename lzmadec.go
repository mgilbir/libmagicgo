// Copyright (c) Ian F. Darwin 1986-1995.
// Software written by Ian F. Darwin and others;
// maintained 1995-present by Christos Zoulas and others.
// Go port: see magic/COPYING for the upstream license (BSD-2-Clause).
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

func (l *lzmaLenDecoder) init() {
	l.choice, l.choice2 = lzmaProbInit, lzmaProbInit
	for i := range l.low {
		for j := range l.low[i] {
			l.low[i][j] = lzmaProbInit
			l.mid[i][j] = lzmaProbInit
		}
	}
	for i := range l.high {
		l.high[i] = lzmaProbInit
	}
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

// lzmaDecoder holds the LZMA state. The output slice doubles as the
// dictionary; dictStart is where the current dictionary began (LZMA2
// dictionary resets).
type lzmaDecoder struct {
	lc, lp, pb uint
	dictSize   uint32
	dictStart  int

	out   []byte
	limit int

	literal []uint16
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
}

func (d *lzmaDecoder) setProps(lc, lp, pb uint) {
	d.lc, d.lp, d.pb = lc, lp, pb
	n := 0x300 << (lc + lp)
	if cap(d.literal) >= n {
		d.literal = d.literal[:n]
	} else {
		d.literal = make([]uint16, n)
	}
}

func (d *lzmaDecoder) resetState() {
	for i := range d.literal {
		d.literal[i] = lzmaProbInit
	}
	for i := range d.posSlot {
		for j := range d.posSlot[i] {
			d.posSlot[i][j] = lzmaProbInit
		}
	}
	fill := func(p []uint16) {
		for i := range p {
			p[i] = lzmaProbInit
		}
	}
	fill(d.posDec[:])
	fill(d.align[:])
	fill(d.isMatch[:])
	fill(d.isRep[:])
	fill(d.isRepG0[:])
	fill(d.isRepG1[:])
	fill(d.isRepG2[:])
	fill(d.isRep0L[:])
	d.lenDec.init()
	d.repLen.init()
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
		probs := d.literal[0x300*lit:]
		sym := uint32(1)
		if st >= 7 {
			match := uint32(d.out[len(d.out)-int(d.rep[0])-1])
			for sym < 0x100 {
				mb := match >> 7 & 1
				match <<= 1
				b, err := rc.bit(&probs[(1+mb)<<8+sym])
				if err != nil {
					return err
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
				return err
			}
			sym = sym<<1 | b
		}
		d.out = append(d.out, byte(sym))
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

// decodeLZMA1 decodes a raw LZMA stream (as in .lzma and lzip files).
// size is the uncompressed size, or -1 if unknown (end marker needed).
// It returns the number of input bytes the stream took when it ended,
// whether it ended, and errLZMAData for corrupt data. With lzip set it
// behaves like lzlib: it stops when fewer than lzipMargin input bytes are
// left, and only accepts end markers with a zero length field.
func decodeLZMA1(in []byte, lc, lp, pb uint, dict uint32, size int64, limit int, lzip bool) (out []byte, used int, ended bool, err error) {
	d := &lzmaDecoder{dictSize: lzmaDictSize(dict), limit: limit}
	d.setProps(lc, lp, pb)
	d.resetState()
	rc := &lzmaRC{in: in}
	if err := rc.init(); err != nil {
		if err == errLZMAInput {
			return nil, 0, false, nil
		}
		return nil, 0, false, err
	}
	if lzip {
		rc.margin = lzipMargin
	}
	for {
		if size >= 0 && int64(len(d.out)) >= size {
			d.out = d.out[:size]
			return d.out, rc.pos, true, nil
		}
		err := d.symbol(rc)
		switch err {
		case nil:
		case errLZMAEnd:
			if err := rc.normalize(); err != nil {
				return d.out, rc.pos, false, nil
			}
			if lzip {
				if d.eosLen != 0 {
					return d.out, rc.pos, false, errLZMAData
				}
				return d.out, rc.pos, true, nil
			}
			if rc.code != 0 || (size >= 0 && int64(len(d.out)) != size) {
				return d.out, rc.pos, false, errLZMAData
			}
			return d.out, rc.pos, true, nil
		case errLZMAInput, errLZMALimit:
			return d.out[:min(len(d.out), limit)], rc.pos, false, nil
		default:
			return d.out, rc.pos, false, err
		}
		if size >= 0 && int64(len(d.out)) > size {
			d.out = d.out[:size]
		}
	}
}

// decodeLZMA2 decodes an LZMA2 stream as in an xz block, like liblzma's
// lzma2 decoder. used is the number of bytes consumed when it ended.
func decodeLZMA2(in []byte, dict uint32, out []byte, limit int) (_ []byte, used int, ended bool, err error) {
	d := &lzmaDecoder{dictSize: lzmaDictSize(dict), limit: limit, out: out, dictStart: len(out)}
	pos := 0
	needDictReset, needProps := true, true
	for {
		if len(d.out) >= limit {
			return d.out[:limit], pos, false, nil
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
					return d.out[:limit], pos, false, nil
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
			if err == errLZMAInput {
				return d.out, pos, false, nil
			}
			return d.out, pos, false, err
		}
		target := len(d.out) + unpacked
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
				return d.out[:limit], pos + rc.pos, false, nil
			default:
				// End markers are not allowed in LZMA2.
				return d.out, pos + rc.pos, false, errLZMAData
			}
		}
		if len(d.out) > target {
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
