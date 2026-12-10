// Go port of is_simh.c from file(1).
// Copyright (c) Ian F. Darwin and Christos Zoulas.
// Distributed under the BSD license reproduced in magic/COPYING.

package magic

import "encoding/binary"

// Parse SIM-H tape files
// http://simh.trailing-edge.com/docs/simh_magtape.pdf

// simhTapemarks is the number of tapemarks checked (SIMH_TAPEMARKS); 0
// checks all the records and tapemarks.
const simhTapemarks = 10

// simhGetLen reads a little-endian record length at buf[uc:uc+4].
func simhGetLen(buf []byte, uc int) (n uint32, bad bool) {
	n = binary.LittleEndian.Uint32(buf[uc:])
	if n == 0xffffffff { // check for End of Medium
		return n, false
	}
	// Check bits 25 to 28 are not used
	bad = n&0x00ffffff != n&0x0fffffff
	n &= 0x00ffffff // keep only the record len
	if n&1 != 0 {
		n++
	}
	return n, bad
}

func simhParse(buf []byte) bool {
	ue := len(buf)
	uc := 0
	nt, nr := 0, 0
	for ue-uc >= 4 {
		nbytes, bad := simhGetLen(buf, uc)
		uc += 4
		if bad {
			return false
		}
		if (nt > 0 || nr > 0) && nbytes == 0xffffffff {
			// EOM after at least one record or tapemark
			break
		}
		if nbytes == 0 {
			nt++ // count tapemarks
			if simhTapemarks != 0 && nt == simhTapemarks {
				break
			}
			continue
		}
		// handle a data record
		uc += int(nbytes)
		if ue-uc < 4 {
			break
		}
		cbytes, bad := simhGetLen(buf, uc)
		uc += 4
		if bad {
			return false
		}
		if nbytes != cbytes {
			return false
		}
		nr++
	}
	if nt*4 == uc {
		return false // All examined data was tapemarks (0)
	}
	return nr != 0
}

// isSIMH is file_is_simh().
func (ms *matchState) isSIMH(buf []byte) int {
	mime := ms.flags & Mime
	if ms.flags&(Apple|Extension) != 0 {
		return 0
	}
	if !simhParse(buf) {
		return 0
	}
	if mime == MimeEncoding {
		return 1
	}
	if mime != 0 {
		ms.printf("application/SIMH-tape-data")
	} else {
		ms.printf("SIMH tape data")
	}
	if ms.outErr {
		return -1
	}
	return 1
}
