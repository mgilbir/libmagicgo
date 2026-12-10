//go:build !unix

package magic

import (
	"errors"
	"io/fs"
	"os"
)

// openForRead opens name for reading. Platforms without O_NONBLOCK have no
// FIFOs to block on.
func openForRead(name string) (*os.File, error) {
	return os.Open(name)
}

// osErrText returns what strerror() would say for err. Off unix the
// system's own text is something else ("The system cannot find the file
// specified."), and the description of a file should not depend on the
// system that looked at it, so the errors that have a portable meaning get
// the C text. Anything else keeps the system's text.
func osErrText(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, fs.ErrPermission):
		return "Permission denied"
	case errors.Is(err, fs.ErrExist):
		return "File exists"
	}
	return err.Error()
}
