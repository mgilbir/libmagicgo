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

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"
)

const (
	cdfLoopLimit    = 10000
	cdfElementLimit = 100000
	cdfMemoryLimit  = 16 * 1024 * 1024

	// cdfAllocLimit stands in for calloc() failing: allocations above it
	// are refused instead of being attempted. Upstream's own limits keep
	// all well-formed (and most malformed) inputs far below it.
	cdfAllocLimit = 4 * cdfMemoryLimit

	cdfSecidFree       = -1
	cdfSecidEndOfChain = -2

	cdfMagic = 0xE11AB1A1E011CFD0

	cdfDirectorySize = 128

	cdfDirTypeEmpty       = 0
	cdfDirTypeUserStorage = 1
	cdfDirTypeUserStream  = 2
	cdfDirTypeRootStorage = 5

	// sizeof(cdf_directory_t) and sizeof(cdf_property_info_t) on LP64,
	// used by upstream's limits.
	cdfSizeofDirectory    = 136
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
	cdfErrENOMEM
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
type cdfSat struct {
	tab []byte
	len uint64
}

// get returns sat_tab[sid]. Callers have validated sid like upstream;
// out of range accesses (which upstream never performs) yield
// END_OF_CHAIN.
func (s *cdfSat) get(sid int32) int32 {
	o := uint64(sid) * 4
	if sid < 0 || o+4 > uint64(len(s.tab)) {
		return cdfSecidEndOfChain
	}
	return int32(binary.LittleEndian.Uint32(s.tab[o:]))
}

type cdfStream struct {
	tab    []byte // nil is NULL
	len    uint64 // Number of sectors
	dirlen uint64 // Directory sector size
	ss     uint64 // Sector size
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

type cdfClassID struct {
	dword uint32
	word  [2]uint16
	two   [2]uint8
	six   [6]uint8
}

type cdfSummaryInfoHeader struct {
	byteOrder uint16
	osVersion uint16
	os        uint16
	class     cdfClassID
	count     uint32
}

type cdfProperty struct {
	id   uint32
	typ  uint32
	val  uint64 // pi_u16/pi_u32/pi_u64 bits
	slen uint32 // pi_str.s_len
	str  []byte // pi_str.s_buf[:s_len]
}

type cdfCatalogEntry struct {
	namlen    uint16
	num       uint32
	timestamp uint64
	name      []uint16 // 256 entries once written
}

// cdfReader is the cdf_info_t for a buffer, plus errno.
type cdfReader struct {
	buf   []byte
	errno int
}

func cdfLE16(b []byte, o uint64) uint16 { return binary.LittleEndian.Uint16(b[o:]) }
func cdfLE32(b []byte, o uint64) uint32 { return binary.LittleEndian.Uint32(b[o:]) }
func cdfLE64(b []byte, o uint64) uint64 { return binary.LittleEndian.Uint64(b[o:]) }

func cdfMakeBytes(r *cdfReader, n uint64) []byte {
	if n == 0 {
		n = 1 // malloc(0) is bumped to 1 like cdf_calloc()
	}
	if n > cdfAllocLimit {
		r.errno = cdfErrENOMEM
		return nil
	}
	return make([]byte, n)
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

// readSector is cdf_read_sector(): it reads sector id into dst[offs:].
func (r *cdfReader) readSector(dst []byte, offs, n uint64, h *cdfHeader, id int32) int64 {
	ss := h.secSize()
	if sizeMax/ss < uint64(int64(id)) {
		return -1
	}
	pos := ss + uint64(int64(id))*ss
	b := r.read(pos, n)
	if b == nil {
		return -1
	}
	if offs+n < offs || offs+n > uint64(len(dst)) {
		return -1
	}
	copy(dst[offs:], b)
	return int64(n)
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
	if sat.tab = cdfMakeBytes(r, sat.len*ss); sat.tab == nil {
		return -1
	}

	for i = 0; i < uint64(len(h.masterSat)); i++ {
		if h.masterSat[i] < 0 {
			break
		}
		if r.readSector(sat.tab, ss*i, ss, h, h.masterSat[i]) != int64(ss) {
			sat.tab = nil
			return -1
		}
	}

	msa := cdfMakeBytes(r, ss)
	if msa == nil {
		sat.tab = nil
		return -1
	}
	msaGet := func(k uint64) int32 {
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
			sat.tab = nil
			return -1
		}
		if r.readSector(msa, 0, ss, h, mid) != int64(ss) {
			sat.tab = nil
			return -1
		}
		stop := false
		for k := uint64(0); k < nsatpersec; k, i = k+1, i+1 {
			sec := msaGet(k)
			if sec < 0 {
				stop = true
				break
			}
			if i >= sat.len {
				r.errno = cdfErrEFTYPE
				sat.tab = nil
				return -1
			}
			if r.readSector(sat.tab, ss*i, ss, h, sec) != int64(ss) {
				sat.tab = nil
				return -1
			}
		}
		if stop {
			break
		}
		mid = msaGet(nsatpersec)
	}
	sat.len = i
	return 0
}

// countChain is cdf_count_chain(); it returns sizeMax on error.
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
		if j >= cdfLoopLimit || i >= cdfMemoryLimit/size || sid >= maxsector {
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
	scn.dirlen = max(uint64(h.minSizeStandardStream), n)
	scn.ss = ss

	if sid == cdfSecidEndOfChain || n == 0 {
		return scn.zero()
	}
	if scn.len == sizeMax {
		r.errno = cdfErrEFTYPE
		return scn.zero()
	}
	if scn.tab = cdfMakeBytes(r, scn.len*ss); scn.tab == nil {
		return scn.zero()
	}
	for i, j := uint64(0), uint64(0); sid >= 0; i, j = i+1, j+1 {
		if j >= cdfLoopLimit || i >= scn.len {
			r.errno = cdfErrEFTYPE
			return scn.zero()
		}
		if r.readSector(scn.tab, i*ss, ss, h, sid) != int64(ss) {
			// Upstream accepts a truncated last sector only when
			// reading from a file descriptor; with a buffer the read
			// either succeeds fully or fails.
			r.errno = cdfErrEFTYPE
			return scn.zero()
		}
		sid = sat.get(sid)
	}
	return 0
}

func (r *cdfReader) readShortSectorChain(h *cdfHeader, ssat *cdfSat, sst *cdfStream, sid int32, n uint64, scn *cdfStream) int {
	ss := h.shortSecSize()
	scn.tab = nil
	scn.len = r.countChain(ssat, sid, h.secSize())
	scn.dirlen = n
	scn.ss = ss

	if scn.len == sizeMax {
		r.errno = cdfErrEFTYPE
		return scn.zero()
	}
	if scn.len != 0 && ss > cdfAllocLimit/scn.len {
		r.errno = cdfErrENOMEM
		return scn.zero()
	}
	if scn.tab = cdfMakeBytes(r, scn.len*ss); scn.tab == nil {
		return scn.zero()
	}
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
		return r.readShortSectorChain(h, ssat, sst, sid, n, scn)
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
	nd := ss / cdfDirectorySize
	if nd != 0 && ns > cdfMemoryLimit/nd/cdfSizeofDirectory {
		r.errno = cdfErrEFTYPE
		return nil, -1
	}
	dir := make([]cdfDirectory, ns*nd)
	buf := cdfMakeBytes(r, ss)
	if buf == nil {
		return nil, -1
	}
	for i := uint64(0); i < ns; i++ {
		if r.readSector(buf, 0, ss, h, sid) != int64(ss) {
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

	ssat.tab = nil
	ssat.len = r.countChain(sat, sid, ss)
	if ssat.len == sizeMax {
		r.errno = cdfErrEFTYPE
		return -1
	}
	if ssat.tab = cdfMakeBytes(r, ssat.len*ss); ssat.tab == nil {
		return -1
	}
	for i, j := uint64(0), uint64(0); sid >= 0; i, j = i+1, j+1 {
		if j >= cdfLoopLimit || i >= ssat.len {
			r.errno = cdfErrEFTYPE
			ssat.tab = nil
			return -1
		}
		if r.readSector(ssat.tab, i*ss, ss, h, sid) != int64(ss) {
			ssat.tab = nil
			return -1
		}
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
func (r *cdfReader) readPropertyInfo(sst *cdfStream, h *cdfHeader, offs uint32) ([]cdfProperty, int) {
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

	// Upstream allocates sh_properties entries up front; grow lazily
	// instead, every index used is below sh_properties.
	var inp []cdfProperty
	at := func(i uint64) *cdfProperty {
		for uint64(len(inp)) <= i {
			inp = append(inp, cdfProperty{})
		}
		return &inp[i]
	}

	p := shp + 8
	e := shp + shLen
	if p >= e || !r.checkOffset(sst, e, 0) {
		return fail()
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

func (r *cdfReader) unpackSummaryInfo(sst *cdfStream, h *cdfHeader, ssi *cdfSummaryInfoHeader) ([]cdfProperty, int) {
	if !r.checkOffset(sst, 0, 28) ||
		!r.checkOffset(sst, cdfSectionDeclarationOffset, 20) {
		return nil, -1
	}
	t := sst.tab
	ssi.byteOrder = cdfLE16(t, 0)
	ssi.osVersion = cdfLE16(t, 4)
	ssi.os = cdfLE16(t, 6)
	ssi.class.dword = cdfLE32(t, 8)
	ssi.class.word[0] = cdfLE16(t, 12)
	ssi.class.word[1] = cdfLE16(t, 14)
	copy(ssi.class.two[:], t[16:18])
	copy(ssi.class.six[:], t[18:24])
	ssi.count = cdfLE32(t, 24)
	return r.readPropertyInfo(sst, h, cdfLE32(t, cdfSectionDeclarationOffset+16))
}

// unpackCatalog is cdf_unpack_catalog(), including its peculiar index
// handling (names end up one entry behind their record).
func (r *cdfReader) unpackCatalog(h *cdfHeader, sst *cdfStream) ([]cdfCatalogEntry, int) {
	t := sst.tab
	eb := sst.ss * sst.len
	if eb > uint64(len(t)) {
		eb = uint64(len(t))
	}
	var nr, b uint64
	for nr = 0; ; nr++ {
		if b+2 > eb {
			break
		}
		reclen := uint64(cdfLE16(t, b))
		if reclen == 0 {
			break
		}
		b += reclen
		if b > eb {
			break
		}
	}
	if nr == 0 {
		return nil, -1
	}
	nr--

	var ce []cdfCatalogEntry
	at := func(k uint64) *cdfCatalogEntry {
		for uint64(len(ce)) <= k {
			ce = append(ce, cdfCatalogEntry{})
		}
		return &ce[k]
	}

	var i, j uint64
	var reclen uint16
	for b = 0; i < nr; b += uint64(reclen) {
		cep := at(j)
		if b+2 > eb {
			cep.namlen = 0
			break
		}
		cep.namlen = cdfLE16(t, b)
		at(i).namlen = cep.namlen
		cep = at(j)
		if b+4+4 > eb {
			cep.namlen = 0
			break
		}
		cep.num = cdfLE32(t, b+4)
		at(i).num = cep.num
		cep = at(j)
		if b+8+8 > eb {
			cep.namlen = 0
			break
		}
		cep.timestamp = cdfLE64(t, b+8)
		at(i).timestamp = cep.timestamp
		cep = at(j)
		reclen = cep.namlen

		if reclen == 0 {
			break
		}
		if reclen < 14 {
			cep.namlen = 0
			continue
		}
		cep.namlen = 256 - 1
		rlen := reclen - 14
		if cep.namlen > rlen {
			cep.namlen = rlen
		}
		np := b + 16
		nb := np + uint64(cep.namlen)*2
		if nb > eb {
			cep.namlen = 0
			break
		}
		if cep.name == nil {
			cep.name = make([]uint16, 256)
		}
		for k := uint64(0); k < uint64(cep.namlen); k++ {
			cep.name[k] = cdfLE16(t, np+k*2)
		}
		cep.name[cep.namlen] = 0
		j = i
		i++
	}
	return ce[:min(j, uint64(len(ce)))], 0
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

// cdfU16tos8 is cdf_u16tos8().
func cdfU16tos8(n uint16, p []uint16) string {
	var b []byte
	for i := 0; i < int(n) && i < len(p) && p[i] != 0; i++ {
		b = append(b, byte(p[i]))
	}
	return string(b)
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
func cdfTimestampToUnix(t int64, loc *time.Location) int64 {
	if cdfBaseYear+(t/cdfTimePrec/60/60/24)/365 > 9999 {
		return 0
	}
	wall := time.Unix(windowsTimestampToUnix(t, time.UTC), 0).UTC()
	lt := time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(),
		wall.Minute(), wall.Second(), 0, loc)
	if !lt.IsDST() {
		return lt.Unix()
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
		return lt.Unix()
	}
	_, off := std.Zone()
	return wall.Unix() - int64(off)
}
