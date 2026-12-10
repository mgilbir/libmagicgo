// Behaviour follows print.c and funcs.c from file(1), Copyright (c) Ian F. Darwin and
// Christos Zoulas, distributed under the BSD license in magic/COPYING.

package magic

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// cFormatSpec is a parsed printf conversion.
type cFormatSpec struct {
	flags     string
	width     int
	hasWidth  bool
	prec      int
	hasPrec   bool
	length    string
	verb      byte
	start     int // index of '%'
	end       int // index after the conversion character
	malformed bool
}

// findFormat locates the first printf conversion in s.
func findFormat(s string) (cFormatSpec, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		sp := cFormatSpec{start: i}
		j := i + 1
		for j < len(s) && strings.IndexByte("-+ #0'", s[j]) >= 0 {
			sp.flags += string(s[j])
			j++
		}
		for j < len(s) && cIsDigit(s[j]) {
			sp.hasWidth = true
			sp.width = sp.width*10 + int(s[j]-'0')
			j++
		}
		if j < len(s) && s[j] == '.' {
			sp.hasPrec = true
			j++
			for j < len(s) && cIsDigit(s[j]) {
				sp.prec = sp.prec*10 + int(s[j]-'0')
				j++
			}
		}
		for j < len(s) && strings.IndexByte("hlqjzt", s[j]) >= 0 {
			sp.length += string(s[j])
			j++
		}
		if j >= len(s) {
			sp.malformed = true
			sp.end = j
			return sp, true
		}
		sp.verb = s[j]
		sp.end = j + 1
		return sp, true
	}
	return cFormatSpec{}, false
}

func pad(s string, sp cFormatSpec) string {
	if !sp.hasWidth || len(s) >= sp.width {
		return s
	}
	p := strings.Repeat(" ", sp.width-len(s))
	if strings.Contains(sp.flags, "-") {
		return s + p
	}
	return p + s
}

// cArg is an argument to cSprintf.
type cArg struct {
	kind int // 0 int (32-bit C int), 1 long long, 2 string, 3 double
	i    int64
	s    string
	f    float64
}

func intArg(v int64) cArg      { return cArg{kind: 0, i: v} }
func longlongArg(v int64) cArg { return cArg{kind: 1, i: v} }
func strArg(s string) cArg     { return cArg{kind: 2, s: s} }
func doubleArg(f float64) cArg { return cArg{kind: 3, f: f} }

// cSprintf formats format with a single argument the way C printf does for
// the conversions that can appear in magic descriptions.
func cSprintf(format string, arg cArg) string {
	sp, ok := findFormat(format)
	if !ok {
		return format
	}
	return format[:sp.start] + formatOne(sp, arg) + cSprintfRest(format[sp.end:])
}

// cSprintfRest handles text after the single conversion; any further
// conversion has no argument and is emitted verbatim (descriptions are
// validated to contain at most one).
func cSprintfRest(s string) string {
	return strings.ReplaceAll(s, "%%", "%")
}

func formatOne(sp cFormatSpec, arg cArg) string {
	if sp.malformed {
		return ""
	}
	flags := strings.ReplaceAll(sp.flags, "'", "")
	switch sp.verb {
	case '%':
		return "%"
	case 's':
		var s string
		switch arg.kind {
		case 2:
			s = arg.s
		default:
			s = fmt.Sprint(arg.i)
		}
		if sp.hasPrec && len(s) > sp.prec {
			s = s[:sp.prec]
		}
		return pad(s, sp)
	case 'c':
		var c byte
		if arg.kind == 2 {
			if len(arg.s) > 0 {
				c = arg.s[0]
			}
		} else {
			c = byte(arg.i)
		}
		return pad(string([]byte{c}), sp)
	case 'd', 'i', 'u', 'o', 'x', 'X':
		var v int64
		switch arg.kind {
		case 2:
			v, _ = strconv.ParseInt(arg.s, 10, 64)
		case 3:
			v = int64(arg.f)
		default:
			v = arg.i
		}
		is64 := arg.kind == 1 || strings.Contains(sp.length, "ll") || sp.length == "q" || sp.length == "j"
		switch sp.verb {
		case 'd', 'i':
			if !is64 {
				v = int64(int32(v))
			}
			neg := v < 0
			u := uint64(v)
			if neg {
				u = -u
			}
			return cFormatInt(u, neg, 'd', flags, sp)
		default:
			var u uint64
			if is64 {
				u = uint64(v)
			} else {
				u = uint64(uint32(v))
			}
			return cFormatInt(u, false, sp.verb, flags, sp)
		}
	case 'e', 'E', 'f', 'F', 'g', 'G':
		var f float64
		switch arg.kind {
		case 3:
			f = arg.f
		default:
			f = float64(arg.i)
		}
		prec := 6
		if sp.hasPrec {
			prec = sp.prec
		}
		verb := sp.verb
		if verb == 'F' {
			verb = 'f'
		}
		if (verb == 'g' || verb == 'G') && prec == 0 {
			prec = 1
		}
		gofmt := "%" + flags
		if sp.hasWidth {
			gofmt += strconv.Itoa(sp.width)
		}
		gofmt += "." + strconv.Itoa(prec) + string(verb)
		return fmt.Sprintf(gofmt, f)
	}
	return ""
}

// cFormatInt formats an integer conversion following C printf rules for
// flags, width and precision (Go's fmt differs, e.g. for %#02x).
func cFormatInt(u uint64, neg bool, verb byte, flags string, sp cFormatSpec) string {
	var digits string
	switch verb {
	case 'o':
		digits = strconv.FormatUint(u, 8)
	case 'x':
		digits = strconv.FormatUint(u, 16)
	case 'X':
		digits = strings.ToUpper(strconv.FormatUint(u, 16))
	default:
		digits = strconv.FormatUint(u, 10)
	}
	if sp.hasPrec {
		if sp.prec == 0 && u == 0 {
			digits = ""
		}
		for len(digits) < sp.prec {
			digits = "0" + digits
		}
	}
	alt := strings.Contains(flags, "#")
	prefix := ""
	switch verb {
	case 'd', 'i':
		switch {
		case neg:
			prefix = "-"
		case strings.Contains(flags, "+"):
			prefix = "+"
		case strings.Contains(flags, " "):
			prefix = " "
		}
	case 'o':
		if alt && !strings.HasPrefix(digits, "0") {
			digits = "0" + digits
		}
	case 'x':
		if alt && u != 0 {
			prefix = "0x"
		}
	case 'X':
		if alt && u != 0 {
			prefix = "0X"
		}
	}
	pad := 0
	if sp.hasWidth {
		pad = sp.width - len(prefix) - len(digits)
	}
	if pad <= 0 {
		return prefix + digits
	}
	switch {
	case strings.Contains(flags, "-"):
		return prefix + digits + strings.Repeat(" ", pad)
	case strings.Contains(flags, "0") && !sp.hasPrec:
		return prefix + strings.Repeat("0", pad) + digits
	default:
		return strings.Repeat(" ", pad) + prefix + digits
	}
}

// printable copies str, escaping non-printable characters as octal, like
// file_printable() with a 512-byte buffer.
func printable(str []byte, raw bool) string {
	const bufsiz = 512
	var b []byte
	eptr := bufsiz - 1
	for _, c := range str {
		if c == 0 || len(b) >= eptr {
			break
		}
		if raw || cIsPrint(c) {
			b = append(b, c)
			continue
		}
		if len(b) >= eptr-3 {
			break
		}
		b = append(b, '\\', '0'+(c>>6)&7, '0'+(c>>3)&7, '0'+c&7)
	}
	return string(b)
}

const maxCtime = 0x3afff487cf

func asctime(t time.Time) string {
	return fmt.Sprintf("%.3s %.3s%3d %.2d:%.2d:%.2d %d",
		t.Weekday().String(), t.Month().String(), t.Day(),
		t.Hour(), t.Minute(), t.Second(), t.Year())
}

const (
	timeLocal   = 1
	timeWindows = 2
)

// fmtDatetime formats a time value like file_fmtdatetime().
func fmtDatetime(v uint64, flags int, loc *time.Location) string {
	var t int64
	if flags&timeWindows != 0 {
		var ok bool
		// mktime() with tm_isdst = 0, like upstream.
		if t, ok = cdfTimestampToUnix(int64(v), loc); !ok {
			// Past year 9999 upstream formats an uninitialised time_t
			// (the output changes from run to run); report it with the
			// marker file_fmtdatetime() uses for other bad times.
			return "*Invalid datetime*"
		}
	} else {
		t = int64(v)
	}
	if t > maxCtime {
		return "*Invalid datetime*"
	}
	var tm time.Time
	if flags&timeLocal != 0 {
		tm = time.Unix(t, 0).In(loc)
	} else {
		tm = time.Unix(t, 0).UTC()
	}
	if tm.Year() < -999 || tm.Year() > 9999 {
		return "*Invalid datetime*"
	}
	return asctime(tm)
}

func isLeap(y int) bool {
	return y%4 == 0 && (y%100 != 0 || y%400 == 0)
}

var mdays = [12]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}

// windowsTimestampToUnix reproduces cdf_timestamp_to_timespec(), including
// its approximations.
func windowsTimestampToUnix(t int64, loc *time.Location) int64 {
	const basYear = 1601
	const prec = 10000000
	t /= prec
	sec := int(t % 60)
	t /= 60
	minute := int(t % 60)
	t /= 60
	hour := int(t % 24)
	t /= 24
	year := int(basYear + t/365)
	if year > 9999 {
		return 0
	}
	rdays := 0
	for y := basYear; y < year; y++ {
		rdays += 365
		if isLeap(y) {
			rdays++
		}
	}
	t -= int64(rdays - 1)
	days := int(t)
	mday := days
	for m := 0; m < 12; m++ {
		sub := mdays[m]
		if m == 1 && isLeap(year) {
			sub++
		}
		if mday < sub {
			break
		}
		mday -= sub
	}
	mon := 12
	d := days
	for m := 0; m < 12; m++ {
		d -= mdays[m]
		if m == 1 && isLeap(year) {
			d--
		}
		if d <= 0 {
			mon = m
			break
		}
	}
	return time.Date(year, time.Month(mon+1), mday, hour, minute, sec, 0, loc).Unix()
}

var monthAbbr = [12]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}

// fmtDate formats an MS-DOS date like file_fmtdate() ("%b %d %Y").
func fmtDate(v uint16) string {
	mday := int(v & 0x1f)
	mon := int((v>>5)&0xf) - 1
	if mon < 0 || mon > 11 {
		mon = 0
	}
	year := int(v>>9) + 1980
	return fmt.Sprintf("%s %02d %d", monthAbbr[mon], mday, year)
}

// fmtTime formats an MS-DOS time like file_fmttime() ("%T").
func fmtTime(v uint16) string {
	sec := int(v&0x1f) * 2
	minute := int((v >> 5) & 0x3f)
	hour := int(v >> 11)
	return fmt.Sprintf("%02d:%02d:%02d", hour, minute, sec)
}

// fmtNum parses an octal string like file_fmtnum().
func fmtNumber(s []byte, base int) string {
	if i := indexNUL(s); i >= 0 {
		s = s[:i]
	}
	str := string(s)
	v, n, ovf := cStrtoull(str, base)
	if ovf || n != len(str) {
		return "*Invalid number*"
	}
	return strconv.FormatUint(v, 10)
}

func indexNUL(s []byte) int {
	for i, c := range s {
		if c == 0 {
			return i
		}
	}
	return -1
}

// cstr returns s up to the first NUL.
func cstr(s []byte) []byte {
	if i := indexNUL(s); i >= 0 {
		return s[:i]
	}
	return s
}

// strtrim trims leading and trailing C whitespace.
func strtrim(s []byte) []byte {
	i := 0
	for i < len(s) && cIsSpace(s[i]) {
		i++
	}
	s = s[i:]
	j := len(s)
	for j > 0 && cIsSpace(s[j-1]) {
		j--
	}
	return s[:j]
}

func printGUID(g []byte, be bool) string {
	d1 := uint32(g[0]) | uint32(g[1])<<8 | uint32(g[2])<<16 | uint32(g[3])<<24
	d2 := uint16(g[4]) | uint16(g[5])<<8
	d3 := uint16(g[6]) | uint16(g[7])<<8
	if be {
		d1 = d1>>24 | (d1>>8)&0xff00 | (d1<<8)&0xff0000 | d1<<24
		d2 = d2>>8 | d2<<8
		d3 = d3>>8 | d3<<8
	}
	return fmt.Sprintf("%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15])
}
