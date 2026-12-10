//go:build !unix

package magic

import "io/fs"

func deviceNumbers(fs.FileInfo) (int64, int64) { return 0, 0 }

func accessible(string, uint32) bool { return false }
