// Go port of is_csv.c from file(1).
// Copyright (c) Ian F. Darwin and Christos Zoulas.
// Distributed under the BSD license reproduced in magic/COPYING.

package magic

// Parse CSV object serialization format (RFC-4180, RFC-7111).

// csvLines is the number of lines checked (CSV_LINES); 0 checks them all.
// The last line is always ignored if it does not end in a newline.
const csvLines = 10

func csvEatQuote(buf []byte, uc int) int {
	quote := false
	for uc < len(buf) {
		c := buf[uc]
		uc++
		if c != '"' {
			// We already got one, done.
			if quote {
				return uc - 1
			}
			continue
		}
		// quote-quote escapes
		quote = !quote
	}
	return len(buf)
}

func csvParse(buf []byte) bool {
	nf, tf, nl := 0, 0, 0
	uc := 0
	for uc < len(buf) {
		c := buf[uc]
		uc++
		switch c {
		case '"':
			// Eat until the matching quote
			uc = csvEatQuote(buf, uc)
		case ',':
			nf++
		case '\n':
			nl++
			if csvLines != 0 && nl == csvLines {
				return tf > 1 && tf == nf
			}
			if tf == 0 {
				// First time and no fields, give up
				if nf == 0 {
					return false
				}
				// First time, set the number of fields
				tf = nf
			} else if tf != nf {
				// Field number mismatch, we are done.
				return false
			}
			nf = 0
		}
	}
	return tf >= 1 && nl >= 2
}

// isCSV is file_is_csv(). An empty code stands for upstream's NULL.
func (ms *matchState) isCSV(buf []byte, looksText bool, code string) int {
	mime := ms.flags & Mime
	if !looksText {
		return 0
	}
	if ms.flags&(Apple|Extension) != 0 {
		return 0
	}
	if !csvParse(buf) {
		return 0
	}
	if mime == MimeEncoding {
		return 1
	}
	if mime != 0 {
		ms.printf("text/csv")
	} else if code != "" {
		ms.printf("CSV " + code + " text")
	} else {
		ms.printf("CSV text")
	}
	if ms.outErr {
		return -1
	}
	return 1
}
