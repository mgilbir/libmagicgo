// Go port of readcdf.c from file(1).
//
// Copyright (c) 2008, 2016 Christos Zoulas. All rights reserved.
// Distributed under the BSD license reproduced in magic/COPYING.

package magic

import (
	"fmt"
	"math"
	"strings"
)

type cdfNV struct {
	pattern string
	mime    string
}

var cdfApp2Mime = []cdfNV{
	{"Word", "msword"},
	{"Excel", "vnd.ms-excel"},
	{"Powerpoint", "vnd.ms-powerpoint"},
	{"Crystal Reports", "x-rpt"},
	{"Advanced Installer", "vnd.ms-msi"},
	{"InstallShield", "vnd.ms-msi"},
	{"Microsoft Patch Compiler", "vnd.ms-msi"},
	{"NAnt", "vnd.ms-msi"},
	{"Windows Installer", "vnd.ms-msi"},
}

var cdfName2Mime = []cdfNV{
	{"Book", "vnd.ms-excel"},
	{"Workbook", "vnd.ms-excel"},
	{"WordDocument", "msword"},
	{"PowerPoint", "vnd.ms-powerpoint"},
	{"DigitalSignature", "vnd.ms-msi"},
}

var cdfName2Desc = []cdfNV{
	{"Book", "Microsoft Excel"},
	{"Workbook", "Microsoft Excel"},
	{"WordDocument", "Microsoft Word"},
	{"PowerPoint", "Microsoft PowerPoint"},
	{"DigitalSignature", "Microsoft Installer"},
}

type cdfCV struct {
	clsid [2]uint64
	mime  string
}

var cdfClsid2Mime = []cdfCV{
	{[2]uint64{0x00000000000c1084, 0x46000000000000c0}, "vnd.ms-msi"},
}

var cdfClsid2Desc = []cdfCV{
	{[2]uint64{0x00000000000c1084, 0x46000000000000c0}, "Microsoft Installer"},
}

func cdfClsidToMime(clsid [2]uint64, cv []cdfCV) string {
	for _, c := range cv {
		if clsid == c.clsid {
			return c.mime
		}
	}
	return ""
}

// cdfAsciiLower lowercases like tolower() in the C locale.
func cdfASCIILower(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = cToLower(c)
	}
	return string(b)
}

// cdfAppToMime is cdf_app_to_mime(): strcasestr() in the C locale.
func cdfAppToMime(vbuf string, nv []cdfNV) string {
	h := cdfASCIILower(vbuf)
	for _, e := range nv {
		if strings.Contains(h, cdfASCIILower(e.pattern)) {
			return e.mime
		}
	}
	return ""
}

func (ms *matchState) cdfNotMime() bool { return ms.flags&Mime == 0 }

// cdfFmtG formats like C's "%g".
func cdfFmtG(f float64) string {
	switch {
	case math.IsNaN(f):
		if math.Signbit(f) {
			return "-nan"
		}
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	return cSprintf("%g", doubleArg(f))
}

func (ms *matchState) cdfFilePropertyInfo(info []cdfProperty, root *cdfDirectory) int {
	str := ""
	if !ms.cdfNotMime() && root != nil {
		str = cdfClsidToMime(root.storageUUID, cdfClsid2Mime)
	}

	for i := range info {
		pi := &info[i]
		buf := cdfPropertyName(pi.id)
		switch pi.typ {
		case cdfNull:
		case cdfSigned16:
			if ms.cdfNotMime() {
				ms.printf(fmt.Sprintf(", %s: %d", buf, int16(pi.val)))
			}
		case cdfSigned32:
			if ms.cdfNotMime() {
				ms.printf(fmt.Sprintf(", %s: %d", buf, int32(pi.val)))
			}
		case cdfUnsigned32:
			if ms.cdfNotMime() {
				ms.printf(fmt.Sprintf(", %s: %d", buf, uint32(pi.val)))
			}
		case cdfFloat:
			if ms.cdfNotMime() {
				f := float64(math.Float32frombits(uint32(pi.val)))
				ms.printf(fmt.Sprintf(", %s: %s", buf, cdfFmtG(f)))
			}
		case cdfDouble:
			if ms.cdfNotMime() {
				ms.printf(fmt.Sprintf(", %s: %s", buf, cdfFmtG(math.Float64frombits(pi.val))))
			}
		case cdfLength32String, cdfLength32WString:
			n := int(int32(pi.slen))
			if n > 1 {
				const vbufSize = 1024
				var vbuf []byte
				k := 1
				if pi.typ == cdfLength32WString {
					k++
				}
				s := pi.str
				for p := 0; p < len(s) && len(vbuf) < vbufSize && n > 0; p += k {
					n--
					if s[p] == 0 {
						break
					}
					if cIsPrint(s[p]) {
						vbuf = append(vbuf, s[p])
					}
				}
				if len(vbuf) == vbufSize {
					vbuf = vbuf[:vbufSize-1]
				}
				v := string(vbuf)
				if ms.cdfNotMime() {
					if v != "" {
						ms.printf(fmt.Sprintf(", %s: %s", buf, v))
					}
				} else if str == "" && pi.id == cdfPropertyNameApp {
					str = cdfAppToMime(v, cdfApp2Mime)
				}
			}
		case cdfFiletime:
			tp := int64(pi.val)
			if tp != 0 {
				var s string
				if tp < 1000000000000000 {
					s = cdfElapsedTime(tp)
				} else {
					sec := cdfTimestampToUnix(tp, ms.m.loc)
					s = cdfCtime(sec, ms.m.loc)
				}
				if ms.cdfNotMime() {
					ms.printf(fmt.Sprintf(", %s: %s", buf, s))
				}
			}
		case cdfClipboard:
		default:
			return -1
		}
	}
	if ms.flags&MimeType != 0 {
		if str == "" {
			return 0
		}
		ms.printf("application/" + str)
	}
	return 1
}

func (ms *matchState) cdfFileCatalog(r *cdfReader, h *cdfHeader, sst *cdfStream) int {
	if ms.cdfNotMime() {
		ms.printf("Microsoft Thumbs.db [")
		ce, rv := r.unpackCatalog(h, sst)
		if rv == -1 {
			return -1
		}
		// skip first entry since it has a , or paren
		for i := 1; i < len(ce); i++ {
			sep := ", "
			if i == len(ce)-1 {
				sep = "]"
			}
			ms.printf(cdfU16tos8(ce[i].namlen, ce[i].name) + sep)
		}
	} else if ms.flags&MimeType != 0 {
		ms.printf("application/CDFV2")
	}
	return 1
}

func (ms *matchState) cdfFileSummaryInfo(r *cdfReader, h *cdfHeader, sst *cdfStream, root *cdfDirectory) int {
	var si cdfSummaryInfoHeader
	info, rv := r.unpackSummaryInfo(sst, h, &si)
	if rv == -1 {
		return -1
	}

	if ms.cdfNotMime() {
		ms.printf("Composite Document File V2 Document")
		if si.byteOrder == 0xfffe {
			ms.printf(", Little Endian")
		} else {
			ms.printf(", Big Endian")
		}
		lo, hi := int(si.osVersion&0xff), int(si.osVersion>>8)
		switch si.os {
		case 2:
			ms.printf(fmt.Sprintf(", Os: Windows, Version %d.%d", lo, hi))
		case 1:
			ms.printf(fmt.Sprintf(", Os: MacOS, Version %d.%d", hi, lo))
		default:
			ms.printf(fmt.Sprintf(", Os %d, Version: %d.%d", si.os, lo, hi))
		}
		if root != nil {
			if str := cdfClsidToMime(root.storageUUID, cdfClsid2Desc); str != "" {
				ms.printf(", " + str)
			}
		}
	}

	m := ms.cdfFilePropertyInfo(info, root)
	if m == -1 {
		return -2
	}
	return m
}

func (ms *matchState) cdfFileCatalogInfo(r *cdfReader, h *cdfHeader, sat, ssat *cdfSat, sst *cdfStream, dir []cdfDirectory, scn *cdfStream) int {
	if i := r.readUserStream(h, sat, ssat, sst, dir, "Catalog", scn); i == -1 {
		return i
	}
	return ms.cdfFileCatalog(r, h, scn)
}

func (ms *matchState) cdfCheckSummaryInfo(r *cdfReader, h *cdfHeader, sat, ssat *cdfSat, sst *cdfStream, dir []cdfDirectory, scn *cdfStream, root *cdfDirectory, expn *string) int {
	i := ms.cdfFileSummaryInfo(r, h, scn, root)
	if i < 0 {
		*expn = "Can't expand summary_info"
		return i
	}
	if i == 1 {
		return i
	}
	str := ""
	for j := 0; str == "" && j < len(dir); j++ {
		d := &dir[j]
		var name []byte
		for k := 0; k < len(d.name); k++ {
			c := byte(d.name[k])
			if c == 0 {
				break
			}
			name = append(name, c)
		}
		if ms.cdfNotMime() {
			str = cdfAppToMime(string(name), cdfName2Desc)
		} else {
			str = cdfAppToMime(string(name), cdfName2Mime)
		}
	}
	if ms.cdfNotMime() {
		if str != "" {
			ms.printf(str)
			i = 1
		}
	} else if ms.flags&MimeType != 0 {
		if str == "" {
			str = "vnd.ms-office"
		}
		ms.printf("application/" + str)
		i = 1
	}
	if i <= 0 {
		i = ms.cdfFileCatalogInfo(r, h, sat, ssat, sst, dir, scn)
	}
	return i
}

type cdfSInfo struct {
	name     string
	mime     string
	sections []string
	types    []uint8
}

var cdfSectionInfo = []cdfSInfo{
	{"Encrypted", "encrypted",
		[]string{"EncryptedPackage", "EncryptedSummary"},
		[]uint8{cdfDirTypeUserStream, cdfDirTypeUserStream}},
	{"QuickBooks", "quickbooks",
		[]string{"mfbu_header"},
		[]uint8{cdfDirTypeUserStream}},
	{"Microsoft Excel", "vnd.ms-excel",
		[]string{"Book", "Workbook"},
		[]uint8{cdfDirTypeUserStream, cdfDirTypeUserStream}},
	{"Microsoft Word", "msword",
		[]string{"WordDocument"},
		[]uint8{cdfDirTypeUserStream}},
	{"Microsoft PowerPoint", "vnd.ms-powerpoint",
		[]string{"PowerPoint Document"},
		[]uint8{cdfDirTypeUserStream}},
	{"Microsoft Outlook Message", "vnd.ms-outlook",
		[]string{"__properties_version1.0", "__recip_version1.0_#00000000"},
		[]uint8{cdfDirTypeUserStream, cdfDirTypeUserStorage}},
}

func (ms *matchState) cdfFileDirInfo(dir []cdfDirectory) int {
	for i := range dir {
		d := &dir[i]
		for _, si := range cdfSectionInfo {
			for j, sect := range si.sections {
				if si.types[j] != d.typ ||
					cdfNamecmp(sect, &d.name, len(sect)+1) != 0 {
					continue
				}
				if ms.cdfNotMime() {
					ms.printf("CDFV2 " + si.name)
				} else if ms.flags&MimeType != 0 {
					ms.printf("application/" + si.mime)
				}
				return 1
			}
		}
	}
	return -1
}

const hwp5Signature = "HWP Document File"

// tryCDF is file_trycdf(): 0 no match, 1 (or another non-zero value, like
// upstream) match, -1 error.
func (ms *matchState) tryCDF(buf []byte) int {
	if ms.flags&(Apple|Extension) != 0 {
		return 0
	}
	r := &cdfReader{buf: buf}
	var h cdfHeader
	if r.readHeader(&h) == -1 {
		return 0
	}
	i, expn := ms.cdfTry(r, &h)

	// If we handled it already, return
	if i != -1 {
		return i
	}
	// Provide a default handler
	if ms.cdfNotMime() {
		ms.printf("Composite Document File V2 Document")
		if expn != "" {
			ms.printf(", " + expn)
		}
	} else if ms.flags&MimeType != 0 {
		// https://reposcope.com/mimetype/application/x-ole-storage
		ms.printf("application/x-ole-storage")
	}
	return 1
}

// cdfTry is the body of file_trycdf() after the header has been read.
func (ms *matchState) cdfTry(r *cdfReader, h *cdfHeader) (int, string) {
	var sat, ssat cdfSat
	var sst, scn cdfStream

	if r.readSat(h, &sat) == -1 {
		return -1, "Can't read SAT"
	}
	if r.readSSat(h, &sat, &ssat) == -1 {
		return -1, "Can't read SSAT"
	}
	dir, i := r.readDir(h, &sat)
	if i == -1 {
		return -1, "Can't read directory"
	}
	root, i := r.readShortStream(h, &sat, dir, &sst)
	if i == -1 {
		return -1, "Cannot read short stream"
	}

	expn := ""
	if r.readUserStream(h, &sat, &ssat, &sst, dir, "FileHeader", &scn) != -1 {
		if scn.len*scn.ss >= uint64(len(hwp5Signature)) &&
			len(scn.tab) >= len(hwp5Signature) &&
			string(scn.tab[:len(hwp5Signature)]) == hwp5Signature {
			if ms.cdfNotMime() {
				ms.printf("Hancom HWP (Hangul Word Processor) file, version 5.0")
			} else if ms.flags&MimeType != 0 {
				ms.printf("application/x-hwp")
			}
			return 1, expn
		}
		scn.zero()
	}

	if i = r.readSummaryInfo(h, &sat, &ssat, &sst, dir, &scn); i == -1 {
		if r.errno != cdfErrESRCH {
			expn = "Cannot read summary info"
		}
	} else {
		i = ms.cdfCheckSummaryInfo(r, h, &sat, &ssat, &sst, dir, &scn, root, &expn)
		scn.zero()
	}
	if i <= 0 {
		if i = r.readDocSummaryInfo(h, &sat, &ssat, &sst, dir, &scn); i == -1 {
			if r.errno != cdfErrESRCH {
				expn = "Cannot read summary info"
			}
		} else {
			i = ms.cdfCheckSummaryInfo(r, h, &sat, &ssat, &sst, dir, &scn, root, &expn)
		}
	}
	if i <= 0 {
		i = ms.cdfFileDirInfo(dir)
		if i < 0 {
			expn = "Cannot read section info"
		}
	}
	return i, expn
}
