//go:build linux || solaris || illumos || aix || hurd

package magic

func devMajor(r uint64) int64 { return int64(((r >> 8) & 0xfff) | ((r >> 32) &^ 0xfff)) }
func devMinor(r uint64) int64 { return int64((r & 0xff) | ((r >> 12) &^ 0xff)) }
