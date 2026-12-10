//go:build !linux

package magic

// pipeBuf is PIPE_BUF: a read from a pipe that returns less than this is
// taken to have drained it. 512 is the POSIX minimum and the value on the
// BSDs and macOS.
const pipeBuf = 512
