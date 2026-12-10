package magic

import "regexp"

// Value types of a magic entry. The numbering follows the upstream file(1)
// implementation because entries are ordered with a byte-wise comparison of
// their in-memory representation when two entries have the same strength,
// and the type code is part of that representation.
const (
	typeInvalid     = 0
	typeByte        = 1
	typeShort       = 2
	typeDefault     = 3
	typeLong        = 4
	typeString      = 5
	typeDate        = 6
	typeBeshort     = 7
	typeBelong      = 8
	typeBedate      = 9
	typeLeshort     = 10
	typeLelong      = 11
	typeLedate      = 12
	typePstring     = 13
	typeLdate       = 14
	typeBeldate     = 15
	typeLeldate     = 16
	typeRegex       = 17
	typeBestring16  = 18
	typeLestring16  = 19
	typeSearch      = 20
	typeMedate      = 21
	typeMeldate     = 22
	typeMelong      = 23
	typeQuad        = 24
	typeLequad      = 25
	typeBequad      = 26
	typeQdate       = 27
	typeLeqdate     = 28
	typeBeqdate     = 29
	typeQldate      = 30
	typeLeqldate    = 31
	typeBeqldate    = 32
	typeFloat       = 33
	typeBefloat     = 34
	typeLefloat     = 35
	typeDouble      = 36
	typeBedouble    = 37
	typeLedouble    = 38
	typeBeid3       = 39
	typeLeid3       = 40
	typeIndirect    = 41
	typeQwdate      = 42
	typeLeqwdate    = 43
	typeBeqwdate    = 44
	typeName        = 45
	typeUse         = 46
	typeClear       = 47
	typeDer         = 48
	typeGUID        = 49
	typeLeGUID      = 50
	typeBeGUID      = 51
	typeOffset      = 52
	typeBevarint    = 53
	typeLevarint    = 54
	typeMsdosdate   = 55
	typeLemsdosdate = 56
	typeBemsdosdate = 57
	typeMsdostime   = 58
	typeLemsdostime = 59
	typeBemsdostime = 60
	typeOctal       = 61
)

// Output format class for each type, used to validate printf formats.
const (
	fmtNone = iota
	fmtNum
	fmtStr
	fmtQuad
	fmtFloat
	fmtDouble
)

type typeInfo struct {
	name   string
	typ    uint8
	format int
}

// typeTable is searched in order with a prefix match, exactly like upstream,
// so the order of the entries matters ("beshort" must not be shadowed, etc.).
var typeTable = []typeInfo{
	{"invalid", typeInvalid, fmtNone},
	{"byte", typeByte, fmtNum},
	{"short", typeShort, fmtNum},
	{"default", typeDefault, fmtNone},
	{"long", typeLong, fmtNum},
	{"string", typeString, fmtStr},
	{"date", typeDate, fmtStr},
	{"beshort", typeBeshort, fmtNum},
	{"belong", typeBelong, fmtNum},
	{"bedate", typeBedate, fmtStr},
	{"leshort", typeLeshort, fmtNum},
	{"lelong", typeLelong, fmtNum},
	{"ledate", typeLedate, fmtStr},
	{"pstring", typePstring, fmtStr},
	{"ldate", typeLdate, fmtStr},
	{"beldate", typeBeldate, fmtStr},
	{"leldate", typeLeldate, fmtStr},
	{"regex", typeRegex, fmtStr},
	{"bestring16", typeBestring16, fmtStr},
	{"lestring16", typeLestring16, fmtStr},
	{"search", typeSearch, fmtStr},
	{"medate", typeMedate, fmtStr},
	{"meldate", typeMeldate, fmtStr},
	{"melong", typeMelong, fmtNum},
	{"quad", typeQuad, fmtQuad},
	{"lequad", typeLequad, fmtQuad},
	{"bequad", typeBequad, fmtQuad},
	{"qdate", typeQdate, fmtStr},
	{"leqdate", typeLeqdate, fmtStr},
	{"beqdate", typeBeqdate, fmtStr},
	{"qldate", typeQldate, fmtStr},
	{"leqldate", typeLeqldate, fmtStr},
	{"beqldate", typeBeqldate, fmtStr},
	{"float", typeFloat, fmtFloat},
	{"befloat", typeBefloat, fmtFloat},
	{"lefloat", typeLefloat, fmtFloat},
	{"double", typeDouble, fmtDouble},
	{"bedouble", typeBedouble, fmtDouble},
	{"ledouble", typeLedouble, fmtDouble},
	{"leid3", typeLeid3, fmtNum},
	{"beid3", typeBeid3, fmtNum},
	{"indirect", typeIndirect, fmtNum},
	{"qwdate", typeQwdate, fmtStr},
	{"leqwdate", typeLeqwdate, fmtStr},
	{"beqwdate", typeBeqwdate, fmtStr},
	{"name", typeName, fmtNone},
	{"use", typeUse, fmtNone},
	{"clear", typeClear, fmtNone},
	{"der", typeDer, fmtStr},
	{"guid", typeGUID, fmtStr},
	{"leguid", typeLeGUID, fmtStr},
	{"beguid", typeBeGUID, fmtStr},
	{"offset", typeOffset, fmtQuad},
	{"bevarint", typeBevarint, fmtStr},
	{"levarint", typeLevarint, fmtStr},
	{"msdosdate", typeMsdosdate, fmtStr},
	{"lemsdosdate", typeLemsdosdate, fmtStr},
	{"bemsdosdate", typeBemsdosdate, fmtStr},
	{"msdostime", typeMsdostime, fmtStr},
	{"lemsdostime", typeLemsdostime, fmtStr},
	{"bemsdostime", typeBemsdostime, fmtStr},
	{"octal", typeOctal, fmtStr},
}

// specialTable holds keywords that are not types and cannot take a "u" prefix.
var specialTable = []typeInfo{
	{"der", typeDer, fmtStr},
	{"name", typeName, fmtStr},
	{"use", typeUse, fmtStr},
	{"octal", typeOctal, fmtStr},
}

var typeFormats [62]int
var typeNames [62]string

func init() {
	for _, t := range typeTable {
		typeFormats[t.typ] = t.format
		typeNames[t.typ] = t.name
	}
}

func isStringType(t uint8) bool {
	switch t {
	case typeString, typePstring, typeBestring16, typeLestring16, typeRegex,
		typeSearch, typeIndirect, typeName, typeUse, typeOctal:
		return true
	}
	return false
}

// Entry flags.
const (
	flagIndir       = 0x01  // '(...)' appears
	flagOffAdd      = 0x02  // '>&' or '>...(&' appears
	flagIndirOffAdd = 0x04  // '>&(' appears
	flagUnsigned    = 0x08  // comparison is unsigned
	flagNoSpace     = 0x10  // suppress space before output
	flagBinTest     = 0x20  // test is for a binary type
	flagTextTest    = 0x40  // test is for a text type
	flagOffNegative = 0x80  // relative to the end of file
	flagOffPositive = 0x100 // relative to the beginning of file
)

// Operators for masks and indirect offsets.
const (
	opAnd      = 0
	opOr       = 1
	opXor      = 2
	opAdd      = 3
	opMinus    = 4
	opMultiply = 5
	opDivide   = 6
	opModulo   = 7
	opMask     = 0x07
	opSigned   = 0x20
	opInverse  = 0x40
	opIndirect = 0x80
)

// Conditionals.
const (
	condNone = 0
	condIf   = 1
	condElif = 2
	condElse = 3
)

// String modifier flags.
const (
	strCompactWhitespace         = 1 << 0
	strCompactOptionalWhitespace = 1 << 1
	strIgnoreLowercase           = 1 << 2
	strIgnoreUppercase           = 1 << 3
	regexOffsetStart             = 1 << 4
	strTextTest                  = 1 << 5
	strBinTest                   = 1 << 6
	pstring1BE                   = 1 << 7
	pstring1LE                   = 1 << 7
	pstring2BE                   = 1 << 8
	pstring2LE                   = 1 << 9
	pstring4BE                   = 1 << 10
	pstring4LE                   = 1 << 11
	regexLineCount               = 1 << 11
	pstringLen                   = pstring1BE | pstring2LE | pstring2BE | pstring4LE | pstring4BE
	pstringLengthIncludesItself  = 1 << 12
	strTrim                      = 1 << 13
	strFullWord                  = 1 << 14
	strIgnoreCase                = strIgnoreLowercase | strIgnoreUppercase

	indirectRelative = 1 << 0
)

const (
	maxDesc            = 64
	maxMime            = 80
	maxExt             = 120
	maxString          = 128
	stringDefaultRange = 100
)

// entry is one line of a magic file.
type entry struct {
	flag      uint16
	contLevel uint8
	factor    uint8
	reln      byte
	vallen    uint8
	typ       uint8
	inType    uint8
	inOp      uint8
	maskOp    uint8
	cond      uint8
	factorOp  byte
	offset    int32
	inOffset  int32
	lineno    uint32

	// u emulates the upstream union of the numeric mask with the string
	// range/flags pair. Several code paths read the "other" view of the
	// union, so it is kept as a single word.
	u uint64

	// value holds the comparison value. For numeric types it is the
	// sign-extended integer, for strings the raw (unescaped) bytes.
	q    uint64
	f    float32
	d    float64
	guid [16]byte
	str  []byte

	desc  string
	mime  string
	apple string
	ext   string

	file string // base name of the magic file, for diagnostics
	re   *regexp.Regexp
	reOK bool // regex compiled successfully
}

func (m *entry) numMask() uint64  { return m.u }
func (m *entry) strRange() uint32 { return uint32(m.u) }
func (m *entry) strFlags() uint32 { return uint32(m.u >> 32) }
func (m *entry) setStrRange(v uint32) {
	m.u = m.u&^0xffffffff | uint64(v)
}
func (m *entry) setStrFlags(v uint32) {
	m.u = m.u&0xffffffff | uint64(v)<<32
}

// set is a sorted list of entries: top-level entries each followed by their
// continuations.
type set struct {
	entries []*entry
}
