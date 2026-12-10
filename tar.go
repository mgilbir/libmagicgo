// Go port of is_tar.c and tar.h from file(1).
// Copyright (c) Ian F. Darwin and Christos Zoulas; the tar code was
// originally written by John Gilmore (public domain tar, 1985).
// Distributed under the BSD license reproduced in magic/COPYING.

package magic

// Offsets of the fields of the tar header record (tar.h).
const (
	tarRecordSize = 512
	tarNameOff    = 0
	tarNameLen    = 100
	tarChksumOff  = 148
	tarChksumLen  = 8
	tarMagicOff   = 257
	tarMagicLen   = 8
)

var tarTypes = [...]string{ // should be equal to messages
	"tar archive", // found in ../magic/Magdir/archive
	"POSIX tar archive",
	"POSIX tar archive (GNU)",
}

// isTar is file_is_tar(). The tar test is done first, because if the first
// file in the tar archive starts with a dot, it can be confused with an
// nroff file.
func (ms *matchState) isTar(buf []byte) int {
	mime := ms.flags & Mime
	if ms.flags&(Apple|Extension) != 0 {
		return 0
	}
	tar := tarType(buf)
	if tar < 1 || tar > 3 {
		return 0
	}
	if mime == MimeEncoding {
		return 1
	}
	if mime != 0 {
		ms.printf("application/x-tar")
	} else {
		ms.printf(tarTypes[tar-1])
	}
	if ms.outErr {
		return -1
	}
	return 1
}

// cStrncmpEq reports whether strncmp(a, b, n) == 0, treating bytes past the
// end of either slice as NUL.
func cStrncmpEq(a []byte, b string, n int) bool {
	for i := 0; i < n; i++ {
		var ca, cb byte
		if i < len(a) {
			ca = a[i]
		}
		if i < len(b) {
			cb = b[i]
		}
		if ca != cb {
			return false
		}
		if ca == 0 {
			return true
		}
	}
	return true
}

// tarType returns 0 if the checksum is bad (i.e., probably not a tar
// archive), 1 for an old UNIX tar file, 2 for a Unix Std (POSIX) tar file
// and 3 for a GNU tar file.
func tarType(buf []byte) int {
	const gpkgMatch = "/gpkg-1"

	if len(buf) < tarRecordSize {
		return 0
	}
	hdr := buf[:tarRecordSize]

	// If the file looks like Gentoo GLEP 78 binary package (GPKG), don't
	// waste time on further checks and fall back to magic rules.
	name := hdr[tarNameOff : tarNameOff+tarNameLen]
	for i, c := range name {
		if c == 0 {
			// sizeof(gpkg_match) counts the terminator, so the name
			// has to be longer than the suffix alone.
			if i > len(gpkgMatch) && string(name[i-len(gpkgMatch):i]) == gpkgMatch {
				return 0
			}
			break
		}
	}

	chksum := hdr[tarChksumOff : tarChksumOff+tarChksumLen]
	recsum := tarFromOct(chksum)

	sum := 0
	for _, c := range hdr {
		sum += int(c)
	}
	// Adjust checksum to count the "chksum" field as blanks. The field is
	// a C (signed) char array upstream.
	for _, c := range chksum {
		sum -= int(int8(c))
	}
	sum += ' ' * tarChksumLen

	if sum != recsum {
		return 0 // Not a tar archive
	}

	magic := hdr[tarMagicOff : tarMagicOff+tarMagicLen]
	if cStrncmpEq(magic, "ustar  ", tarMagicLen) {
		return 3 // GNU Unix Standard tar archive
	}
	if cStrncmpEq(magic, "ustar", tarMagicLen) {
		return 2 // Unix Standard tar archive
	}
	return 1 // Old fashioned tar archive
}

// tarFromOct is a quick and dirty octal conversion. The result is -1 if the
// field is invalid (all blank, or non-octal).
func tarFromOct(where []byte) int {
	i := 0
	for i < len(where) && cIsSpace(where[i]) { // Skip spaces
		i++
	}
	if i == len(where) {
		return -1 // All blank field
	}
	value := 0
	for i < len(where) && where[i] >= '0' && where[i] <= '7' { // Scan til non-octal
		value = value<<3 | int(where[i]-'0')
		i++
	}
	if i < len(where) && where[i] != 0 && !cIsSpace(where[i]) {
		return -1 // Ended on non-(space/NUL)
	}
	return value
}
