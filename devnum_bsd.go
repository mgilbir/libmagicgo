//go:build darwin || ios || netbsd || openbsd || dragonfly

package magic

func devMajor(r uint64) int64 { return int64((r >> 24) & 0xff) }
func devMinor(r uint64) int64 { return int64(r & 0xffffff) }
