package magic

// pipeBuf is PIPE_BUF: a read from a pipe that returns less than this is
// taken to have drained it.
const pipeBuf = 4096
