//go:build !unix

package magic

import "os"

// openForRead opens name for reading. Platforms without O_NONBLOCK have no
// FIFOs to block on.
func openForRead(name string) (*os.File, error) {
	return os.Open(name)
}
