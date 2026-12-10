// Tests for the Go port of cdf.c and readcdf.c from file(1).
//
// Copyright (c) 2008 Christos Zoulas. All rights reserved.
// Distributed under the BSD license reproduced in magic/COPYING.

package magic

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// cdfTestEntry is a directory entry for buildCDF. Streams shorter than
// 4096 bytes go into the short stream (ministream), like real files.
type cdfTestEntry struct {
	name string
	typ  uint8
	data []byte
}

type cdfTestOpts struct {
	rootCLSID [2]uint64
	// noMini stores every stream as a long stream and gives the root
	// entry no short stream.
	noMini bool
}

const (
	tSecSize   = 512
	tShortSize = 64
	tMinStd    = 4096
)

// buildCDF assembles a minimal Compound Document File with 512 byte
// sectors and a single SAT sector.
func buildCDF(t testing.TB, entries []cdfTestEntry, o cdfTestOpts) []byte {
	t.Helper()
	var sectors [][]byte
	sat := make([]int32, tSecSize/4)
	for i := range sat {
		sat[i] = cdfSecidFree
	}
	// alloc appends a chain of sectors holding data and returns the
	// first secid.
	alloc := func(data []byte) int32 {
		n := (len(data) + tSecSize - 1) / tSecSize
		if n == 0 {
			return cdfSecidEndOfChain
		}
		first := int32(len(sectors))
		for i := 0; i < n; i++ {
			s := make([]byte, tSecSize)
			copy(s, data[i*tSecSize:])
			id := int32(len(sectors))
			sectors = append(sectors, s)
			if i == n-1 {
				sat[id] = cdfSecidEndOfChain
			} else {
				sat[id] = id + 1
			}
		}
		return first
	}
	sectors = append(sectors, nil) // sector 0: the SAT
	sat[0] = -3                    // CDF_SECID_SECTOR_ALLOCATION_TABLE

	// Directory: root entry first.
	type dent struct {
		cdfTestEntry
		first int32
	}
	ents := []dent{{cdfTestEntry: cdfTestEntry{name: "Root Entry", typ: cdfDirTypeRootStorage}}}
	var mini []byte
	var ssat []int32
	for _, e := range entries {
		d := dent{cdfTestEntry: e, first: cdfSecidEndOfChain}
		if e.typ == cdfDirTypeUserStream && len(e.data) > 0 {
			if !o.noMini && len(e.data) < tMinStd {
				n := (len(e.data) + tShortSize - 1) / tShortSize
				d.first = int32(len(ssat))
				for i := 0; i < n; i++ {
					id := int32(len(ssat))
					if i == n-1 {
						ssat = append(ssat, cdfSecidEndOfChain)
					} else {
						ssat = append(ssat, id+1)
					}
				}
				buf := make([]byte, n*tShortSize)
				copy(buf, e.data)
				mini = append(mini, buf...)
			} else {
				d.first = -100 // allocated below
			}
		}
		ents = append(ents, d)
	}
	ents[0].first = cdfSecidEndOfChain
	if len(mini) > 0 {
		ents[0].first = alloc(mini)
		ents[0].data = mini
	}
	ssatFirst := int32(cdfSecidEndOfChain)
	if len(ssat) > 0 {
		b := make([]byte, len(ssat)*4)
		for i, v := range ssat {
			binary.LittleEndian.PutUint32(b[i*4:], uint32(v))
		}
		ssatFirst = alloc(b)
	}
	for i := range ents {
		if ents[i].first == -100 {
			ents[i].first = alloc(ents[i].data)
		}
	}
	dir := make([]byte, ((len(ents)+3)/4)*4*cdfDirectorySize)
	for i, e := range ents {
		b := dir[i*cdfDirectorySize:]
		for k, c := range e.name {
			binary.LittleEndian.PutUint16(b[k*2:], uint16(c))
		}
		binary.LittleEndian.PutUint16(b[64:], uint16(2*(len(e.name)+1)))
		b[66] = e.typ
		b[67] = 1
		binary.LittleEndian.PutUint32(b[68:], 0xffffffff)
		next := uint32(0xffffffff)
		if i > 0 && i+1 < len(ents) {
			next = uint32(i + 1)
		}
		binary.LittleEndian.PutUint32(b[72:], next)
		child := uint32(0xffffffff)
		if i == 0 && len(ents) > 1 {
			child = 1
		}
		binary.LittleEndian.PutUint32(b[76:], child)
		if i == 0 {
			binary.LittleEndian.PutUint64(b[80:], o.rootCLSID[0])
			binary.LittleEndian.PutUint64(b[88:], o.rootCLSID[1])
		}
		binary.LittleEndian.PutUint32(b[116:], uint32(e.first))
		binary.LittleEndian.PutUint32(b[120:], uint32(len(e.data)))
	}
	for i := len(ents); i*cdfDirectorySize < len(dir); i++ {
		b := dir[i*cdfDirectorySize:]
		binary.LittleEndian.PutUint32(b[68:], 0xffffffff)
		binary.LittleEndian.PutUint32(b[72:], 0xffffffff)
		binary.LittleEndian.PutUint32(b[76:], 0xffffffff)
	}
	dirFirst := alloc(dir)

	if len(sectors) > len(sat) {
		t.Fatal("buildCDF: too many sectors")
	}
	sectors[0] = make([]byte, tSecSize)
	for i, v := range sat {
		binary.LittleEndian.PutUint32(sectors[0][i*4:], uint32(v))
	}

	h := make([]byte, 512)
	binary.LittleEndian.PutUint64(h[0:], cdfMagic)
	binary.LittleEndian.PutUint16(h[24:], 0x3e)
	binary.LittleEndian.PutUint16(h[26:], 3)
	binary.LittleEndian.PutUint16(h[28:], 0xfffe)
	binary.LittleEndian.PutUint16(h[30:], 9)
	binary.LittleEndian.PutUint16(h[32:], 6)
	binary.LittleEndian.PutUint32(h[44:], 1)
	binary.LittleEndian.PutUint32(h[48:], uint32(dirFirst))
	minStd := uint32(tMinStd)
	if o.noMini {
		minStd = 0
	}
	binary.LittleEndian.PutUint32(h[56:], minStd)
	binary.LittleEndian.PutUint32(h[60:], uint32(ssatFirst))
	nssat := uint32(0)
	if len(ssat) > 0 {
		nssat = uint32((len(ssat)*4 + tSecSize - 1) / tSecSize)
	}
	binary.LittleEndian.PutUint32(h[64:], nssat)
	binary.LittleEndian.PutUint32(h[68:], uint32(0xfffffffe))
	binary.LittleEndian.PutUint32(h[72:], 0)
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(h[76+i*4:], 0xffffffff)
	}
	binary.LittleEndian.PutUint32(h[76:], 0)

	out := h
	for _, s := range sectors {
		out = append(out, s...)
	}
	return out
}

// cdfTestProp is a property for buildPropertySet; val is the encoded value
// following the type word.
type cdfTestProp struct {
	id  uint32
	typ uint32
	val []byte
}

func propString(id uint32, s string) cdfTestProp {
	b := make([]byte, 4, 4+len(s)+4)
	binary.LittleEndian.PutUint32(b, uint32(len(s)+1))
	b = append(b, s...)
	b = append(b, 0)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return cdfTestProp{id, cdfLength32String, b}
}

func propU32(id, typ, v uint32) cdfTestProp {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return cdfTestProp{id, typ, b}
}

func propFiletime(id uint32, v uint64) cdfTestProp {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return cdfTestProp{id, cdfFiletime, b}
}

func unixToFiletime(sec int64) uint64 {
	return uint64(sec+11644473600) * cdfTimePrec
}

// buildPropertySet builds a (Document)SummaryInformation stream with one
// section.
func buildPropertySet(os, osVersion uint16, props []cdfTestProp) []byte {
	hdr := make([]byte, 48)
	binary.LittleEndian.PutUint16(hdr[0:], 0xfffe)
	binary.LittleEndian.PutUint16(hdr[4:], osVersion)
	binary.LittleEndian.PutUint16(hdr[6:], os)
	binary.LittleEndian.PutUint32(hdr[24:], 1)
	binary.LittleEndian.PutUint32(hdr[0x1c+16:], 48)

	idx := make([]byte, 8+8*len(props))
	var vals []byte
	for i, p := range props {
		binary.LittleEndian.PutUint32(idx[8+i*8:], p.id)
		binary.LittleEndian.PutUint32(idx[12+i*8:], uint32(len(idx)+len(vals)))
		v := make([]byte, 4)
		binary.LittleEndian.PutUint32(v, p.typ)
		vals = append(vals, v...)
		vals = append(vals, p.val...)
	}
	binary.LittleEndian.PutUint32(idx[0:], uint32(len(idx)+len(vals)))
	binary.LittleEndian.PutUint32(idx[4:], uint32(len(props)))
	out := append(hdr, idx...)
	return append(out, vals...)
}

const (
	summaryName    = "\x05SummaryInformation"
	docSummaryName = "\x05DocumentSummaryInformation"
)

var msiCLSID = [2]uint64{0x00000000000c1084, 0x46000000000000c0}

func cdfTestCases(t testing.TB) []struct {
	name       string
	data       []byte
	desc, mime string
} {
	create := int64(1268355300) // Fri Mar 12 00:55:00 2010 UTC
	summer := int64(1271440140) // Fri Apr 16 17:49:00 2010 UTC
	wordSummary := buildPropertySet(2, 0x0106, []cdfTestProp{
		{1, cdfSigned16, []byte{0xe4, 0x04, 0, 0}},
		propString(2, "Hello"),
		propString(4, "Somebody"),
		propU32(9, cdfSigned32, 0xffffffff),
		propFiletime(0x0a, 600*cdfTimePrec),
		propString(0x12, "Microsoft Office Word"),
		propFiletime(0x0c, unixToFiletime(create)),
		propFiletime(0x0d, unixToFiletime(summer)),
		propFiletime(0x0b, 0),
		propU32(0x0e, cdfUnsigned32, 3),
		propU32(0x15, cdfFloat, 0x3fc00000),
	})
	wordDesc := "Composite Document File V2 Document, Little Endian, Os: Windows, Version 6.1" +
		", Code page: 1252, Title: Hello, Author: Somebody, Revision Number: -1" +
		", Total Editing Time: 10:00, Name of Creating Application: Microsoft Office Word" +
		", Create Time/Date: Fri Mar 12 00:55:00 2010, Last Saved Time/Date: Fri Apr 16 17:49:00 2010" +
		", Number of Pages: 3, 0x15: 1.5"

	return []struct {
		name       string
		data       []byte
		desc, mime string
	}{
		{"word", buildCDF(t, []cdfTestEntry{
			{summaryName, cdfDirTypeUserStream, wordSummary},
			{"WordDocument", cdfDirTypeUserStream, make([]byte, 5000)},
		}, cdfTestOpts{}), wordDesc, "application/msword"},
		{"word-long-streams", buildCDF(t, []cdfTestEntry{
			{"WordDocument", cdfDirTypeUserStream, make([]byte, 100)},
			{summaryName, cdfDirTypeUserStream, wordSummary},
		}, cdfTestOpts{noMini: true}), wordDesc, "application/msword"},
		{"mac-os", buildCDF(t, []cdfTestEntry{
			{summaryName, cdfDirTypeUserStream, buildPropertySet(1, 0x0a03, []cdfTestProp{
				propString(0x12, "Microsoft Macintosh Excel"),
			})},
			{"Workbook", cdfDirTypeUserStream, make([]byte, 100)},
		}, cdfTestOpts{}),
			"Composite Document File V2 Document, Little Endian, Os: MacOS, Version 10.3, Name of Creating Application: Microsoft Macintosh Excel",
			"application/vnd.ms-excel"},
		{"msi", buildCDF(t, []cdfTestEntry{
			{summaryName, cdfDirTypeUserStream, buildPropertySet(2, 0x0106, []cdfTestProp{
				propString(2, "Installation Database"),
				propString(0x12, "Windows Installer XML"),
			})},
		}, cdfTestOpts{rootCLSID: msiCLSID}),
			"Composite Document File V2 Document, Little Endian, Os: Windows, Version 6.1, Microsoft Installer, Title: Installation Database, Name of Creating Application: Windows Installer XML",
			"application/vnd.ms-msi"},
		{"unknown-app", buildCDF(t, []cdfTestEntry{
			{summaryName, cdfDirTypeUserStream, buildPropertySet(3, 0x0201, []cdfTestProp{
				propString(0x12, "Something"),
			})},
			{"Workbook", cdfDirTypeUserStream, make([]byte, 100)},
		}, cdfTestOpts{}),
			"Composite Document File V2 Document, Little Endian, Os 3, Version: 1.2, Name of Creating Application: Something",
			"application/vnd.ms-excel"},
		{"doc-summary-only", buildCDF(t, []cdfTestEntry{
			{docSummaryName, cdfDirTypeUserStream, buildPropertySet(2, 0x0106, []cdfTestProp{
				propU32(0x0f, cdfSigned32, 42),
			})},
		}, cdfTestOpts{}),
			"Composite Document File V2 Document, Little Endian, Os: Windows, Version 6.1, Number of Words: 42",
			"application/vnd.ms-office"},
		{"hwp5", buildCDF(t, []cdfTestEntry{
			{"FileHeader", cdfDirTypeUserStream, append([]byte("HWP Document File"), make([]byte, 239)...)},
		}, cdfTestOpts{}),
			"Hancom HWP (Hangul Word Processor) file, version 5.0", "application/x-hwp"},
		{"word-no-summary", buildCDF(t, []cdfTestEntry{
			{"WordDocument", cdfDirTypeUserStream, make([]byte, 100)},
		}, cdfTestOpts{}), "CDFV2 Microsoft Word", "application/msword"},
		{"powerpoint-no-summary", buildCDF(t, []cdfTestEntry{
			{"PowerPoint Document", cdfDirTypeUserStream, make([]byte, 100)},
		}, cdfTestOpts{}), "CDFV2 Microsoft PowerPoint", "application/vnd.ms-powerpoint"},
		{"encrypted", buildCDF(t, []cdfTestEntry{
			{"EncryptionInfo", cdfDirTypeUserStream, make([]byte, 100)},
			{"EncryptedPackage", cdfDirTypeUserStream, make([]byte, 5000)},
		}, cdfTestOpts{}), "CDFV2 Encrypted", "application/encrypted"},
		{"outlook", buildCDF(t, []cdfTestEntry{
			{"__recip_version1.0_#00000000", cdfDirTypeUserStorage, nil},
			{"__properties_version1.0", cdfDirTypeUserStream, make([]byte, 100)},
		}, cdfTestOpts{}), "CDFV2 Microsoft Outlook Message", "application/vnd.ms-outlook"},
		{"empty", buildCDF(t, nil, cdfTestOpts{}),
			"Composite Document File V2 Document, Cannot read section info", "application/x-ole-storage"},
		{"bool-property", buildCDF(t, []cdfTestEntry{
			{summaryName, cdfDirTypeUserStream, buildPropertySet(2, 0x0106, []cdfTestProp{
				propU32(0x16, cdfBool, 1),
			})},
		}, cdfTestOpts{}),
			// cdf_file_property_info() fails on the boolean after the
			// header has been printed; upstream then falls through to the
			// default handler.
			"Composite Document File V2 Document, Little Endian, Os: Windows, Version 6.1" +
				"Composite Document File V2 Document, Cannot read section info",
			"application/x-ole-storage"},
		{"bad-sat", func() []byte {
			b := buildCDF(t, nil, cdfTestOpts{})
			binary.LittleEndian.PutUint32(b[76:], 1000)
			return b
		}(), "Composite Document File V2 Document, Can't read SAT", "application/x-ole-storage"},
		{"bad-summary", func() []byte {
			// A summary information stream whose section offset points
			// outside the stream.
			ps := buildPropertySet(2, 0x0106, []cdfTestProp{propString(2, "x")})
			binary.LittleEndian.PutUint32(ps[0x1c+16:], 4000)
			return buildCDF(t, []cdfTestEntry{
				{summaryName, cdfDirTypeUserStream, ps},
				{"WordDocument", cdfDirTypeUserStream, make([]byte, 100)},
			}, cdfTestOpts{})
		}(), "CDFV2 Microsoft Word", "application/msword"},
	}
}

func TestCDF(t *testing.T) {
	desc, err := New(WithLocation(time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	mime, err := New(WithLocation(time.UTC), WithFlags(MimeType))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cdfTestCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := desc.Buffer(tc.data); got != tc.desc {
				t.Errorf("description\n got: %q\nwant: %q", got, tc.desc)
			}
			if got, _ := mime.Buffer(tc.data); got != tc.mime {
				t.Errorf("mime\n got: %q\nwant: %q", got, tc.mime)
			}
		})
	}
}

// TestCDFTitle is upstream's tests/cdf-title.
func TestCDFTitle(t *testing.T) {
	m, err := New(WithLocation(time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.File("testdata/cdf/cdf-title.doc")
	if err != nil {
		t.Fatal(err)
	}
	want := "Composite Document File V2 Document, Little Endian, Os: Windows, Version 5.0, Title: Hello"
	if got != want {
		t.Errorf("\n got: %q\nwant: %q", got, want)
	}
}

func TestCDFAppleExtension(t *testing.T) {
	data := cdfTestCases(t)[0].data
	for _, f := range []Flags{Apple, Extension} {
		m, err := New(WithFlags(f))
		if err != nil {
			t.Fatal(err)
		}
		ms := &matchState{m: m, flags: f}
		if r := ms.tryCDF(data); r != 0 || len(ms.out) != 0 {
			t.Errorf("flags %v: tryCDF = %d, %q; want 0", f, r, ms.out)
		}
	}
}

func TestCDFTimestamp(t *testing.T) {
	ams, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip(err)
	}
	toUnix := func(ft int64) int64 {
		sec, ok := cdfTimestampToUnix(ft, ams)
		if !ok {
			t.Fatalf("cdfTimestampToUnix(%#x) not ok", ft)
		}
		return sec
	}
	// mktime() with tm_isdst = 0 treats a summer wall time as standard
	// time, so ctime() shows it one hour later.
	ft := int64(unixToFiletime(1271440140)) // Fri Apr 16 17:49:00 2010 UTC
	if got := cdfCtime(toUnix(ft), ams); got != "Fri Apr 16 18:49:00 2010" {
		t.Errorf("summer: got %q", got)
	}
	ft = int64(unixToFiletime(1268355300)) // Fri Mar 12 00:55:00 2010 UTC
	if got := cdfCtime(toUnix(ft), ams); got != "Fri Mar 12 00:55:00 2010" {
		t.Errorf("winter: got %q", got)
	}
	if got := cdfElapsedTime(((2*24+3)*3600 + 4*60 + 5) * cdfTimePrec); got != "2d+03:04:05" {
		t.Errorf("elapsed: got %q", got)
	}
}

func FuzzCDF(f *testing.F) {
	for _, tc := range cdfTestCases(f) {
		f.Add(tc.data)
	}
	for _, p := range []string{
		"testdata/cdf/cdf-title.doc",
		"testdata/upstream/HWP2016.hwp.testfile",
	} {
		if b, err := os.ReadFile(filepath.FromSlash(p)); err == nil {
			f.Add(b)
		}
	}
	m, err := New(WithLocation(time.UTC))
	if err != nil {
		f.Fatal(err)
	}
	for _, b := range [][]byte{cdfC2Input(), cdfC10Input(), cdfVectorInput(f, 100000),
		cdfFiletimeInput(f, 0x7fffffffffffffff)} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, fl := range []Flags{0, MimeType} {
			// No panic, and allocations within the bound of cdf.go.
			checkCDFBudget(t, m, fl, data)
		}
	})
}
