//go:build unix

package magic

import (
	"io/fs"
	"syscall"
)

func deviceNumbers(st fs.FileInfo) (int64, int64) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	rdev := uint64(sys.Rdev)
	return devMajor(rdev), devMinor(rdev)
}

// accessible reports whether access(2) grants the given mode (2 = W_OK,
// 1 = X_OK) on name.
func accessible(name string, mode uint32) bool {
	return syscall.Access(name, mode) == nil
}
