//go:build unix

package magic

import (
	"os"
	"syscall"
)

// openForRead opens name for reading without ever blocking in open(2).
//
// A plain open of a FIFO blocks until a writer shows up, and a path that
// was a regular file when it was examined can be a FIFO by the time it is
// opened. Upstream opens with O_NONBLOCK for the same reason.
func openForRead(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// osErrText returns strerror() for err: on unix the text of the errno is
// exactly that, apart from the capital letter.
func osErrText(err error) string { return err.Error() }
