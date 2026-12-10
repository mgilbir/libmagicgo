package magic

// FreeBSD 12 and later use a 64-bit dev_t (see <sys/types.h>).
func devMajor(r uint64) int64 { return int64((r>>32)&0xffffff00 | (r>>8)&0xff) }
func devMinor(r uint64) int64 { return int64((r>>24)&0xff00 | r&0xffff00ff) }
