// Go port of cdf.c, cdf.h and cdf_time.c from file(1).
//
// Copyright (c) 2008 Christos Zoulas. All rights reserved.
// Distributed under the BSD license reproduced in magic/COPYING.

package magic

// Parse Composite Document Files, the format used in Microsoft Office
// document files before they switched to zipped XML.
// Info from: http://sc.openoffice.org/compdocfileformat.pdf
//
// N.B. This is the "Composite Document File" format, and not the
// "Compound Document Format", nor the "Channel Definition Format".
//
// Unlike upstream, which reads through a cdf_info_t that can be either a
// file descriptor or a buffer, this port only reads from a byte slice (the
// buffer case). All structures are decoded explicitly as little endian.
//
// Memory. Upstream sizes its tables from header fields and chain lengths
// and calloc()s them before reading a single sector; with lazy calloc that
// costs nothing until the read fails. In Go the memory is committed and
// zeroed, so a few KB of input could allocate hundreds of MB. This port
// derives every allocation from what the buffer can actually hold, and
// fails *before* allocating exactly when upstream's reads would fail
// afterwards, so results are unchanged:
//
//   - A sector chain that cdf_count_chain() accepts has no repeated sector
//     (a repeat is a cycle, which hits CDF_LOOP_LIMIT). Every sector of a
//     long chain must be read from the buffer, so a chain longer than the
//     number of whole sectors in the buffer cannot be read. The same holds
//     for short sector chains against the short stream.
//   - The SAT may legitimately name the same sector many times, so it is
//     not copied: cdfSat records where each table sector lives in the
//     buffer instead.
//   - Property entries are recorded only while the printer can still look
//     at them (see readPropertyInfo).
//
// With n = len(buf), parsing allocates at most 24*n + 64 KiB in total:
// the short stream (<= n), the directory (128 bytes per 128 byte entry,
// <= n), the short SAT sector ids (4 bytes per sector, <= 4*n with 1 byte
// sectors), three user streams (FileHeader and the two summaries, <= n
// each), and the property entries of two summaries (48 bytes per 8 index
// bytes, <= 6*n each): 21*n. The 64 KiB covers the master SAT sector ids
// (at most CDF_LOOP_LIMIT int32s) and small fixed structures. Formatting
// the result costs at most 8 bytes per output byte (ms.out grows in 1.25x
// steps, about 5x cumulated, plus one string per piece), and ms.printf caps
// the output at 1 MiB. cdf_bounds_test.go enforces the sum.

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"
)

const (
	cdfLoopLimit    = 10000
	cdfElementLimit = 100000

	cdfSecidFree       = -1
	cdfSecidEndOfChain = -2

	cdfMagic = 0xE11AB1A1E011CFD0

	cdfDirectorySize = 128

	cdfDirTypeEmpty       = 0
	cdfDirTypeUserStorage = 1
	cdfDirTypeUserStream  = 2
	cdfDirTypeRootStorage = 5

	// sizeof(cdf_property_info_t) on LP64; upstream's CDF_PROP_LIMIT is
	// defined in terms of it.
	cdfSizeofPropertyInfo = 24

	cdfSectionDeclarationOffset = 0x1c

	cdfTimePrec = 10000000
	cdfBaseYear = 1601

	sizeMax = ^uint64(0)
)

// Variant types.
const (
	cdfEmpty            = 0x00000000
	cdfNull             = 0x00000001
	cdfSigned16         = 0x00000002
	cdfSigned32         = 0x00000003
	cdfFloat            = 0x00000004
	cdfDouble           = 0x00000005
	cdfBool             = 0x0000000b
	cdfUnsigned32       = 0x00000013
	cdfSigned64         = 0x00000014
	cdfUnsigned64       = 0x00000015
	cdfLength32String   = 0x0000001e
	cdfLength32WString  = 0x0000001f
	cdfFiletime         = 0x00000040
	cdfClipboard        = 0x00000047
	cdfVector           = 0x00001000
	cdfArray            = 0x00002000
	cdfByref            = 0x00004000
	cdfReserved         = 0x00008000
	cdfTypemask         = 0x00000fff
	cdfPropertyNameApp  = 0x00000012
	cdfPropertyLocaleID = 0x80000000
)

// errno values that matter to the callers.
const (
	cdfErrEINVAL = iota + 1
	cdfErrEFTYPE
	cdfErrESRCH
)

type cdfHeader struct {
	magic                      uint64
	revision                   uint16
	version                    uint16
	byteOrder                  uint16
	secSizeP2                  uint16
	shortSecSizeP2             uint16
	numSectorsInSat            uint32
	secidFirstDirectory        uint32
	minSizeStandardStream      uint32
	secidFirstSectorInShortSat int32
	numSectorsInShortSat       uint32
	secidFirstSectorInMSat     int32
	numSectorsInMSat           uint32
	masterSat                  [436 / 4]int32
}

func (h *cdfHeader) secSize() uint64      { return 1 << h.secSizeP2 }
func (h *cdfHeader) shortSecSize() uint64 { return 1 << h.shortSecSizeP2 }

type cdfDirectory struct {
	name        [32]uint16
	namelen     uint16
	typ         uint8
	color       uint8
	leftChild   int32
	rightChild  int32
	storage     int32
	storageUUID [2]uint64
	flags       uint32
	created     int64
	modified    int64
	firstSector int32
	size        uint32
}

// cdfSat is a sector allocation table: sat_len sectors of secids.
//
// Upstream copies the table sectors into one calloc()ed array. Here the
// table is the concatenation of sectors that stay in the buffer: table
// sector q is sector secs[q] for q < len(secs); the SAT continues with the
// sectors listed by the master SAT sectors msa[0], msa[1], ..., per of them
// each. The SAT can name one sector many times (a 1 KB input can describe a
// 16 MB table), so a copy would not be bounded by the input; this costs 4
// bytes per short SAT sector and per master SAT sector read.
type cdfSat struct {
	len  uint64 // sat_len
	buf  []byte
	ss   uint64  // sector size
	secs []int32 // the first table sectors
	msa  []int32 // SAT only: master SAT sectors, each naming per table sectors
	per  uint64
}

// sectorPos returns the buffer offset of table sector q. All sectors were
// read successfully when the table was built.
func (s *cdfSat) sectorPos(q uint64) (uint64, bool) {
	var id int32
	if q < uint64(len(s.secs)) {
		id = s.secs[q]
	} else {
		k := q - uint64(len(s.secs))
		if s.per == 0 || k/s.per >= uint64(len(s.msa)) {
			return 0, false
		}
		m := s.ss + uint64(s.msa[k/s.per])*s.ss + (k%s.per)*4
		if m+4 > uint64(len(s.buf)) {
			return 0, false
		}
		id = int32(cdfLE32(s.buf, m))
	}
	pos := s.ss + uint64(int64(id))*s.ss
	if id < 0 || pos+s.ss > uint64(len(s.buf)) {
		return 0, false
	}
	return pos, true
}

// byteAt returns byte o of the table.
func (s *cdfSat) byteAt(o uint64) (byte, bool) {
	pos, ok := s.sectorPos(o / s.ss)
	if !ok {
		return 0, false
	}
	return s.buf[pos+o%s.ss], true
}

// get returns sat_tab[sid]. Callers have validated sid like upstream;
// out of range accesses (which upstream never performs) yield
// END_OF_CHAIN.
func (s *cdfSat) get(sid int32) int32 {
	o := uint64(int64(sid)) * 4
	if sid < 0 || o+4 > s.len*s.ss {
		return cdfSecidEndOfChain
	}
	if s.ss >= 4 {
		// Sector sizes are powers of two: an entry never straddles two
		// sectors.
		pos, ok := s.sectorPos(o / s.ss)
		if !ok {
			return cdfSecidEndOfChain
		}
		return int32(cdfLE32(s.buf, pos+o%s.ss))
	}
	var v uint32
	for k := uint64(0); k < 4; k++ {
		c, ok := s.byteAt(o + k)
		if !ok {
			return cdfSecidEndOfChain
		}
		v |= uint32(c) << (8 * k)
	}
	return int32(v)
}

type cdfStream struct {
	tab []byte // nil is NULL
	len uint64 // Number of sectors
	ss  uint64 // Sector size
}

func (s *cdfStream) zero() int {
	*s = cdfStream{}
	return -1
}

// size is ss * sst_len, the extent cdf_check_stream_offset() permits.
func (s *cdfStream) size() uint64 { return s.ss * s.len }

// checkOffset is cdf_check_stream_offset(): the range [off, off+tail) must
// lie within the stream.
func (r *cdfReader) checkOffset(s *cdfStream, off, tail uint64) bool {
	e := off + tail
	if e >= off && e <= s.size() && e <= uint64(len(s.tab)) {
		return true
	}
	r.errno = cdfErrEFTYPE
	return false
}

// cdfSummaryInfoHeader holds the fields of cdf_summary_info_header_t that
// are printed (upstream also decodes the class id and section count).
type cdfSummaryInfoHeader struct {
	byteOrder uint16
	osVersion uint16
	os        uint16
}

type cdfProperty struct {
	id   uint32
	typ  uint32
	val  uint64 // pi_u16/pi_u32/pi_u64 bits
	slen uint32 // pi_str.s_len
	str  []byte // pi_str.s_buf[:s_len]
}

// cdfReader is the cdf_info_t for a buffer, plus errno.
type cdfReader struct {
	buf   []byte
	errno int
}

func cdfLE16(b []byte, o uint64) uint16 { return binary.LittleEndian.Uint16(b[o:]) }
func cdfLE32(b []byte, o uint64) uint32 { return binary.LittleEndian.Uint32(b[o:]) }
func cdfLE64(b []byte, o uint64) uint64 { return binary.LittleEndian.Uint64(b[o:]) }

// cdfMakeBytes is cdf_calloc() for bytes. Callers bound n by the input.
func cdfMakeBytes(n uint64) []byte {
	if n == 0 {
		n = 1 // malloc(0) is bumped to 1 like cdf_calloc()
	}
	return make([]byte, n)
}

// sectors returns how many whole sectors of size ss the buffer holds after
// the header, i.e. the number of secids id >= 0 that cdf_read_sector() can
// read: sector id occupies [ss*(id+1), ss*(id+2)).
func (r *cdfReader) sectors(ss uint64) uint64 {
	n := uint64(len(r.buf)) / ss
	if n == 0 {
		return 0
	}
	return n - 1
}

func (r *cdfReader) read(off, n uint64) []byte {
	siz := off + n
	if siz < off || siz > uint64(len(r.buf)) {
		r.errno = cdfErrEINVAL
		return nil
	}
	return r.buf[off:siz]
}

func (r *cdfReader) readHeader(h *cdfHeader) int {
	b := r.read(0, 512)
	if b == nil {
		return -1
	}
	h.magic = cdfLE64(b, 0)
	h.revision = cdfLE16(b, 24)
	h.version = cdfLE16(b, 26)
	h.byteOrder = cdfLE16(b, 28)
	h.secSizeP2 = cdfLE16(b, 30)
	h.shortSecSizeP2 = cdfLE16(b, 32)
	h.numSectorsInSat = cdfLE32(b, 44)
	h.secidFirstDirectory = cdfLE32(b, 48)
	h.minSizeStandardStream = cdfLE32(b, 56)
	h.secidFirstSectorInShortSat = int32(cdfLE32(b, 60))
	h.numSectorsInShortSat = cdfLE32(b, 64)
	h.secidFirstSectorInMSat = int32(cdfLE32(b, 68))
	h.numSectorsInMSat = cdfLE32(b, 72)
	for i := range h.masterSat {
		h.masterSat[i] = int32(cdfLE32(b, 76+uint64(i)*4))
	}
	if h.magic != cdfMagic || h.secSizeP2 > 20 || h.shortSecSizeP2 > 20 {
		r.errno = cdfErrEFTYPE
		return -1
	}
	return 0
}

// sector is cdf_read_sector() without the copy: it returns sector id as a
// slice of the buffer, or nil.
func (r *cdfReader) sector(h *cdfHeader, id int32) []byte {
	ss := h.secSize()
	if sizeMax/ss < uint64(int64(id)) {
		return nil
	}
	return r.read(ss+uint64(int64(id))*ss, ss)
}

// readSector is cdf_read_sector(): it reads sector id into dst[offs:].
func (r *cdfReader) readSector(dst []byte, offs uint64, h *cdfHeader, id int32) bool {
	b := r.sector(h, id)
	if b == nil || offs+uint64(len(b)) > uint64(len(dst)) {
		return false
	}
	copy(dst[offs:], b)
	return true
}

func (r *cdfReader) readShortSector(sst *cdfStream, dst []byte, offs, n uint64, h *cdfHeader, id int32) int64 {
	ss := h.shortSecSize()
	if sizeMax/ss < uint64(int64(id)) {
		return -1
	}
	pos := uint64(int64(id)) * ss
	if pos+n < pos || pos+n > h.secSize()*sst.len || pos+n > uint64(len(sst.tab)) ||
		offs+n > uint64(len(dst)) {
		r.errno = cdfErrEFTYPE
		return -1
	}
	copy(dst[offs:], sst.tab[pos:pos+n])
	return int64(n)
}

// readSat reads the sector allocation table.
func (r *cdfReader) readSat(h *cdfHeader, sat *cdfSat) int {
	ss := h.secSize()
	nsatpersec := ss/4 - 1 // wraps like size_t for tiny sectors

	var i uint64
	for i = 0; i < uint64(len(h.masterSat)); i++ {
		if h.masterSat[i] == cdfSecidFree {
			break
		}
	}

	secLimit := uint64(math.MaxUint32) / (64 * ss)
	if (nsatpersec > 0 && uint64(h.numSectorsInMSat) > secLimit/nsatpersec) ||
		i > secLimit {
		r.errno = cdfErrEFTYPE
		return -1
	}

	sat.len = uint64(h.numSectorsInMSat)*nsatpersec + i
	const satLimit = 16 * 1024 * 1024
	if sat.len > satLimit/ss {
		r.errno = cdfErrEFTYPE
		return -1
	}
	// Upstream calloc()s sat_len * ss bytes here (up to 16 MB) and copies
	// the table sectors into it; see cdfSat for why this port does not.
	*sat = cdfSat{len: sat.len, buf: r.buf, ss: ss, per: nsatpersec}

	for i = 0; i < uint64(len(h.masterSat)); i++ {
		if h.masterSat[i] < 0 {
			break
		}
		if r.sector(h, h.masterSat[i]) == nil {
			return -1
		}
	}
	sat.secs = h.masterSat[:i:i]

	// msaGet reads entry k of a master SAT sector; nsatpersec wraps for
	// sectors under 4 bytes, so k can be out of range (upstream reads
	// past its buffer then).
	msaGet := func(msa []byte, k uint64) int32 {
		if k > uint64(len(msa))/4 || k*4+4 > uint64(len(msa)) {
			return cdfSecidEndOfChain
		}
		return int32(cdfLE32(msa, k*4))
	}

	mid := h.secidFirstSectorInMSat
	for j := uint64(0); j < uint64(h.numSectorsInMSat); j++ {
		if mid < 0 {
			break
		}
		if j >= cdfLoopLimit {
			r.errno = cdfErrEFTYPE
			return -1
		}
		msa := r.sector(h, mid)
		if msa == nil {
			return -1
		}
		if nsatpersec > 0 {
			if sat.msa == nil {
				// At most this many master SAT sectors can be read.
				n := min(uint64(h.numSectorsInMSat), cdfLoopLimit,
					(sat.len-i)/nsatpersec+1)
				sat.msa = make([]int32, 0, n)
			}
			sat.msa = append(sat.msa, mid)
		}
		stop := false
		for k := uint64(0); k < nsatpersec; k, i = k+1, i+1 {
			sec := msaGet(msa, k)
			if sec < 0 {
				stop = true
				break
			}
			if i >= sat.len {
				r.errno = cdfErrEFTYPE
				return -1
			}
			if r.sector(h, sec) == nil {
				return -1
			}
		}
		if stop {
			break
		}
		mid = msaGet(msa, nsatpersec)
	}
	sat.len = i
	return 0
}

// countChain is cdf_count_chain(); it returns sizeMax on error.
//
// A chain it accepts has no repeated secid: the next secid is a function
// of the current one, so a repeat would loop until CDF_LOOP_LIMIT.
func (r *cdfReader) countChain(sat *cdfSat, sid int32, size uint64) uint64 {
	if size == 0 || sat.len > sizeMax/size {
		r.errno = cdfErrEFTYPE
		return sizeMax
	}
	maxsector := int32(sat.len * size / 4)

	if sid == cdfSecidEndOfChain {
		// 0-length chain.
		return 0
	}

	var i, j uint64
	for ; sid >= 0; i, j = i+1, j+1 {
		if j >= cdfLoopLimit || sid >= maxsector {
			r.errno = cdfErrEFTYPE
			return sizeMax
		}
		sid = sat.get(sid)
	}
	if i == 0 {
		r.errno = cdfErrEFTYPE
		return sizeMax
	}
	return i
}

func (r *cdfReader) readLongSectorChain(h *cdfHeader, sat *cdfSat, sid int32, n uint64, scn *cdfStream) int {
	ss := h.secSize()
	scn.tab = nil
	scn.len = r.countChain(sat, sid, ss)
	scn.ss = ss

	if sid == cdfSecidEndOfChain || n == 0 {
		return scn.zero()
	}
	if scn.len == sizeMax {
		r.errno = cdfErrEFTYPE
		return scn.zero()
	}
	// The chain's sectors are distinct and must all be read from the
	// buffer: if it cannot hold that many, the loop below fails on a
	// read. Fail the same way before allocating.
	if scn.len > r.sectors(ss) {
		r.errno = cdfErrEFTYPE
		return scn.zero()
	}
	scn.tab = cdfMakeBytes(scn.len * ss)
	for i, j := uint64(0), uint64(0); sid >= 0; i, j = i+1, j+1 {
		if j >= cdfLoopLimit || i >= scn.len {
			r.errno = cdfErrEFTYPE
			return scn.zero()
		}
		if !r.readSector(scn.tab, i*ss, h, sid) {
			// Upstream has a "last sector might be truncated" branch
			// here, but cdf_read() never returns a short count (it
			// returns -1), so that branch is dead in 5.48.
			r.errno = cdfErrEFTYPE
			return scn.zero()
		}
		sid = sat.get(sid)
	}
	return 0
}

func (r *cdfReader) readShortSectorChain(h *cdfHeader, ssat *cdfSat, sst *cdfStream, sid int32, scn *cdfStream) int {
	ss := h.shortSecSize()
	scn.tab = nil
	scn.len = r.countChain(ssat, sid, h.secSize())
	scn.ss = ss

	if scn.len == sizeMax {
		r.errno = cdfErrEFTYPE
		return scn.zero()
	}
	// Like the long chain: distinct short sectors that must all lie in
	// the short stream (readShortSector's bound). Without this a 1 MiB
	// short sector size made every lookup allocate up to 10000 MiB.
	avail := min(h.secSize()*sst.len, uint64(len(sst.tab)))
	if scn.len > avail/ss {
		r.errno = cdfErrEFTYPE
		return scn.zero()
	}
	scn.tab = cdfMakeBytes(scn.len * ss)
	for i, j := uint64(0), uint64(0); sid >= 0; i, j = i+1, j+1 {
		if j >= cdfLoopLimit || i >= scn.len {
			r.errno = cdfErrEFTYPE
			return scn.zero()
		}
		if r.readShortSector(sst, scn.tab, i*ss, ss, h, sid) != int64(ss) {
			r.errno = cdfErrEFTYPE
			return scn.zero()
		}
		sid = ssat.get(sid)
	}
	return 0
}

func (r *cdfReader) readSectorChain(h *cdfHeader, sat, ssat *cdfSat, sst *cdfStream, sid int32, n uint64, scn *cdfStream) int {
	if n < uint64(h.minSizeStandardStream) && sst.tab != nil {
		return r.readShortSectorChain(h, ssat, sst, sid, scn)
	}
	return r.readLongSectorChain(h, sat, sid, n, scn)
}

func cdfUnpackDir(d *cdfDirectory, b []byte) {
	for k := range d.name {
		d.name[k] = cdfLE16(b, uint64(k)*2)
	}
	d.namelen = cdfLE16(b, 64)
	d.typ = b[66]
	d.color = b[67]
	d.leftChild = int32(cdfLE32(b, 68))
	d.rightChild = int32(cdfLE32(b, 72))
	d.storage = int32(cdfLE32(b, 76))
	d.storageUUID[0] = cdfLE64(b, 80)
	d.storageUUID[1] = cdfLE64(b, 88)
	d.flags = cdfLE32(b, 96)
	d.created = int64(cdfLE64(b, 100))
	d.modified = int64(cdfLE64(b, 108))
	d.firstSector = int32(cdfLE32(b, 116))
	d.size = cdfLE32(b, 120)
}

func (r *cdfReader) readDir(h *cdfHeader, sat *cdfSat) ([]cdfDirectory, int) {
	ss := h.secSize()
	sid := int32(h.secidFirstDirectory)

	ns := r.countChain(sat, sid, ss)
	if ns == sizeMax {
		return nil, -1
	}
	// Distinct sectors, all read from the buffer (see readLongSectorChain).
	// The decoded entries take as much memory as the sectors they come
	// from (128 bytes each).
	if ns > r.sectors(ss) {
		r.errno = cdfErrEFTYPE
		return nil, -1
	}
	nd := ss / cdfDirectorySize
	dir := make([]cdfDirectory, ns*nd)
	for i := uint64(0); i < ns; i++ {
		// Upstream copies each sector to a scratch buffer first.
		buf := r.sector(h, sid)
		if buf == nil {
			r.errno = cdfErrEFTYPE
			return nil, -1
		}
		for j := uint64(0); j < nd; j++ {
			cdfUnpackDir(&dir[i*nd+j], buf[j*cdfDirectorySize:])
		}
		sid = sat.get(sid)
	}
	return dir, 0
}

func (r *cdfReader) readSSat(h *cdfHeader, sat *cdfSat, ssat *cdfSat) int {
	ss := h.secSize()
	sid := h.secidFirstSectorInShortSat

	*ssat = cdfSat{buf: r.buf, ss: ss}
	ssat.len = r.countChain(sat, sid, ss)
	if ssat.len == sizeMax {
		r.errno = cdfErrEFTYPE
		return -1
	}
	// Distinct sectors, all read from the buffer (see readLongSectorChain).
	if ssat.len > r.sectors(ss) {
		r.errno = cdfErrEINVAL // what the failing cdf_read() would set
		return -1
	}
	// Upstream copies the sectors; recording their ids is enough.
	ssat.secs = make([]int32, 0, ssat.len)
	for i, j := uint64(0), uint64(0); sid >= 0; i, j = i+1, j+1 {
		if j >= cdfLoopLimit || i >= ssat.len {
			r.errno = cdfErrEFTYPE
			return -1
		}
		if r.sector(h, sid) == nil {
			return -1
		}
		ssat.secs = append(ssat.secs, sid)
		sid = sat.get(sid)
	}
	return 0
}

// readShortStream reads the root storage's stream; root is nil when there
// is no root storage entry.
func (r *cdfReader) readShortStream(h *cdfHeader, sat *cdfSat, dir []cdfDirectory, scn *cdfStream) (*cdfDirectory, int) {
	var root *cdfDirectory
	for i := range dir {
		if dir[i].typ == cdfDirTypeRootStorage {
			root = &dir[i]
			break
		}
	}
	// If the it is not there, just fake it; some docs don't have it
	if root == nil || root.firstSector < 0 {
		scn.zero()
		return root, 0
	}
	return root, r.readLongSectorChain(h, sat, root.firstSector, uint64(root.size), scn)
}

// cdfNamecmp compares the NUL-terminated ASCII name d (l characters,
// including the terminator) with a directory name.
func cdfNamecmp(d string, s *[32]uint16, l int) int {
	for k := 0; k < l; k++ {
		var c byte
		if k < len(d) {
			c = d[k]
		}
		if k >= len(s) {
			return int(c)
		}
		if uint16(c) != s[k] {
			return int(c) - int(s[k])
		}
	}
	return 0
}

// findStream returns the 1-based index of the named entry, or 0.
func (r *cdfReader) findStream(dir []cdfDirectory, name string, typ uint8) int {
	for i := range dir {
		if dir[i].typ == typ && cdfNamecmp(name, &dir[i].name, len(name)+1) == 0 {
			return i + 1
		}
	}
	r.errno = cdfErrESRCH
	return 0
}

func (r *cdfReader) readUserStream(h *cdfHeader, sat, ssat *cdfSat, sst *cdfStream, dir []cdfDirectory, name string, scn *cdfStream) int {
	i := r.findStream(dir, name, cdfDirTypeUserStream)
	if i <= 0 {
		*scn = cdfStream{}
		return -1
	}
	d := &dir[i-1]
	return r.readSectorChain(h, sat, ssat, sst, d.firstSector, uint64(d.size), scn)
}

func (r *cdfReader) readSummaryInfo(h *cdfHeader, sat, ssat *cdfSat, sst *cdfStream, dir []cdfDirectory, scn *cdfStream) int {
	return r.readUserStream(h, sat, ssat, sst, dir, "\x05SummaryInformation", scn)
}

func (r *cdfReader) readDocSummaryInfo(h *cdfHeader, sat, ssat *cdfSat, sst *cdfStream, dir []cdfDirectory, scn *cdfStream) int {
	return r.readUserStream(h, sat, ssat, sst, dir, "\x05DocumentSummaryInformation", scn)
}

const (
	cdfShlenLimit = math.MaxUint32 / 64
	cdfPropLimit  = math.MaxUint32 / (64 * cdfSizeofPropertyInfo)
)

// propertyInfoPos is cdf_get_property_info_pos(); offsets are relative to
// the stream start. It returns -1 on failure.
func (r *cdfReader) propertyInfoPos(sst *cdfStream, p, e, i uint64) int64 {
	tail := (i << 1) + 1
	if p >= e {
		return -1
	}
	if !r.checkOffset(sst, p, (tail+1)*4) {
		return -1
	}
	ofs := uint64(cdfLE32(sst.tab, p+tail*4))
	if ofs < 8 {
		return -1
	}
	ofs -= 8
	if ofs > e-p {
		return -1
	}
	return int64(p + ofs)
}

// copyInfo is cdf_copy_info(): q is the value offset, e the section end.
func cdfCopyInfo(inp *cdfProperty, tab []byte, q, e, n uint64) bool {
	if inp.typ&cdfVector != 0 {
		return false
	}
	if q > e || e-q < n || q+n > uint64(len(tab)) {
		return false
	}
	switch n {
	case 2:
		inp.val = uint64(cdfLE16(tab, q))
	case 4:
		inp.val = uint64(cdfLE32(tab, q))
	case 8:
		inp.val = cdfLE64(tab, q)
	}
	return true
}

// readPropertyInfo is cdf_read_property_info() for a single section.
//
// Upstream returns sh_properties entries. This returns a prefix of them
// that ends with the first entry whose type has CDF_VECTOR set: the only
// consumer, cdfFilePropertyInfo(), returns -1 on that entry (no vector type
// is handled there), so nothing after it is ever looked at. Parsing still
// runs to the end, so success and failure are upstream's. The prefix
// matters because a string vector does not advance past zero-length
// elements: one 12 byte value can expand to CDF_ELEMENT_LIMIT entries.
func (r *cdfReader) readPropertyInfo(sst *cdfStream, offs uint32) ([]cdfProperty, int) {
	fail := func() ([]cdfProperty, int) {
		r.errno = cdfErrEFTYPE
		return nil, -1
	}
	if offs > math.MaxUint32/4 {
		return fail()
	}
	shp := uint64(offs)
	if !r.checkOffset(sst, shp, 8) {
		return fail()
	}
	shLen := uint64(cdfLE32(sst.tab, shp))
	if shLen > cdfShlenLimit {
		return fail()
	}
	if !r.checkOffset(sst, shp, shLen) {
		return fail()
	}
	shProperties := uint64(cdfLE32(sst.tab, shp+4))
	if shProperties > cdfPropLimit {
		return fail()
	}

	p := shp + 8
	e := shp + shLen
	if p >= e || !r.checkOffset(sst, e, 0) {
		return fail()
	}

	// Upstream allocates sh_properties entries up front. Entry i is only
	// recorded after propertyInfoPos(i) has found its 8 index bytes at
	// p+8*i inside the stream (entries are recorded in order, and none
	// after the first vector), so the stream bounds the count.
	limit := min(sst.size(), uint64(len(sst.tab)))
	inp := make([]cdfProperty, 0, min(shProperties, (limit-p)/8))
	recording := true
	var discard cdfProperty
	at := func(i uint64) *cdfProperty {
		if i < uint64(len(inp)) {
			return &inp[i]
		}
		if !recording {
			discard = cdfProperty{}
			return &discard
		}
		for uint64(len(inp)) <= i {
			inp = append(inp, cdfProperty{})
		}
		return &inp[i]
	}

	tab := sst.tab
	for i := uint64(0); i < shProperties; i++ {
		qi := r.propertyInfoPos(sst, p, e, i)
		if qi < 0 {
			return fail()
		}
		q := uint64(qi)
		pi := at(i)
		pi.id = cdfLE32(tab, p+(i<<1)*4)
		left := e - q
		if left < 4 {
			return fail()
		}
		pi.typ = cdfLE32(tab, q)
		if pi.typ&cdfVector != 0 {
			recording = false
		}
		var nelements, slen uint64
		if pi.typ&cdfVector != 0 {
			if left < 8 {
				return fail()
			}
			nelements = uint64(cdfLE32(tab, q+4))
			if nelements > cdfElementLimit || nelements == 0 {
				return fail()
			}
			slen = 2
		} else {
			nelements = 1
			slen = 1
		}
		o4 := slen * 4
		unknown := false
		if pi.typ&(cdfArray|cdfByref|cdfReserved) != 0 {
			unknown = true
		} else {
			switch pi.typ & cdfTypemask {
			case cdfNull, cdfEmpty:
			case cdfSigned16:
				unknown = !cdfCopyInfo(pi, tab, q+o4, e, 2)
			case cdfSigned32, cdfBool, cdfUnsigned32, cdfFloat:
				unknown = !cdfCopyInfo(pi, tab, q+o4, e, 4)
			case cdfSigned64, cdfUnsigned64, cdfDouble, cdfFiletime:
				unknown = !cdfCopyInfo(pi, tab, q+o4, e, 8)
			case cdfLength32String, cdfLength32WString:
				for j := uint64(0); j < nelements && i < shProperties; j, i = j+1, i+1 {
					if o4+4 > left {
						return fail()
					}
					l := uint64(cdfLE32(tab, q+slen*4))
					o4 += 4
					if o4+l > left {
						return fail()
					}
					ps := at(i)
					ps.slen = uint32(l)
					ps.str = tab[q+o4 : q+o4+l]
					if l&1 != 0 {
						l++
					}
					slen += l >> 1
					o4 = slen * 4
				}
				i--
			case cdfClipboard:
				unknown = pi.typ&cdfVector != 0
			default:
				unknown = true
			}
		}
		if unknown {
			pi.val, pi.slen, pi.str = 0, 0, nil
		}
	}
	return inp, 0
}

func (r *cdfReader) unpackSummaryInfo(sst *cdfStream, ssi *cdfSummaryInfoHeader) ([]cdfProperty, int) {
	if !r.checkOffset(sst, 0, 28) ||
		!r.checkOffset(sst, cdfSectionDeclarationOffset, 20) {
		return nil, -1
	}
	t := sst.tab
	ssi.byteOrder = cdfLE16(t, 0)
	ssi.osVersion = cdfLE16(t, 4)
	ssi.os = cdfLE16(t, 6)
	return r.readPropertyInfo(sst, cdfLE32(t, cdfSectionDeclarationOffset+16))
}

func cdfPropertyName(p uint32) string {
	switch p {
	case 0x01:
		return "Code page"
	case 0x02:
		return "Title"
	case 0x03:
		return "Subject"
	case 0x04:
		return "Author"
	case 0x05:
		return "Keywords"
	case 0x06:
		return "Comments"
	case 0x07:
		return "Template"
	case 0x08:
		return "Last Saved By"
	case 0x09:
		return "Revision Number"
	case 0x0a:
		return "Total Editing Time"
	case 0x0b:
		return "Last Printed"
	case 0x0c:
		return "Create Time/Date"
	case 0x0d:
		return "Last Saved Time/Date"
	case 0x0e:
		return "Number of Pages"
	case 0x0f:
		return "Number of Words"
	case 0x10:
		return "Number of Characters"
	case 0x11:
		return "Thumbnail"
	case cdfPropertyNameApp:
		return "Name of Creating Application"
	case 0x13:
		return "Security"
	case cdfPropertyLocaleID:
		return "Locale ID"
	}
	if p == 0 {
		return "0"
	}
	return fmt.Sprintf("%#x", p)
}

func cdfElapsedTime(ts int64) string {
	ts /= cdfTimePrec
	secs := int32(ts % 60)
	ts /= 60
	mins := int32(ts % 60)
	ts /= 60
	hours := int32(ts % 24)
	ts /= 24
	days := int32(ts)

	s := ""
	if days != 0 {
		s += fmt.Sprintf("%dd+", days)
	}
	if days != 0 || hours != 0 {
		s += fmt.Sprintf("%.2d:", hours)
	}
	s += fmt.Sprintf("%.2d:", mins)
	s += fmt.Sprintf("%.2d", secs)
	return s
}

// cdfCtime is cdf_ctime() with the trailing newline removed.
func cdfCtime(sec int64, loc *time.Location) string {
	if sec > maxCtime {
		return fmt.Sprintf("*Bad* %#16.16x", uint64(sec))
	}
	return asctime(time.Unix(sec, 0).In(loc))
}

// cdfTimestampToUnix is cdf_timestamp_to_timespec(). Upstream fills a
// struct tm with tm_isdst = 0 and hands it to mktime(), so a wall time that
// falls in daylight saving time is interpreted as standard time (and ends up
// printed one hour later by ctime()). windowsTimestampToUnix() does the
// date arithmetic; this adds the mktime() tm_isdst = 0 behaviour.
//
// ok is false when the (approximate) year is past 9999. Upstream returns -1
// then without setting tv_sec, and its callers print whatever was on the
// stack (it varies from run to run), so there is no defined result to
// reproduce; callers print an explicit invalid marker instead.
func cdfTimestampToUnix(t int64, loc *time.Location) (sec int64, ok bool) {
	if cdfBaseYear+(t/cdfTimePrec/60/60/24)/365 > 9999 {
		return 0, false
	}
	wall := time.Unix(windowsTimestampToUnix(t, time.UTC), 0).UTC()
	lt := time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(),
		wall.Minute(), wall.Second(), 0, loc)
	if !lt.IsDST() {
		return lt.Unix(), true
	}
	// Find the standard time offset in effect before this DST period.
	std := lt
	for n := 0; n < 4 && std.IsDST(); n++ {
		start, _ := std.ZoneBounds()
		if start.IsZero() {
			break
		}
		std = start.Add(-time.Second)
	}
	if std.IsDST() {
		return lt.Unix(), true
	}
	_, off := std.Zone()
	return wall.Unix() - int64(off), true
}
