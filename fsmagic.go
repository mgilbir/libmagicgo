// Behaviour follows fsmagic.c from file(1), Copyright (c) Ian F. Darwin and
// Christos Zoulas, distributed under the BSD license in magic/COPYING.

package magic

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

var errEmptyLink = errors.New("empty link target")

// fsmagic reports file system object types that are not regular files
// (file_fsmagic()). It returns true when it produced the result.
func (ms *matchState) fsmagic(name string) (bool, error) {
	mime := ms.flags & Mime
	silent := ms.flags&(Apple|Extension) != 0
	var st fs.FileInfo
	var err error
	if ms.flags&Symlink == 0 {
		st, err = os.Lstat(name)
	} else {
		st, err = os.Stat(name)
	}
	if err != nil {
		if ms.flags&Error != 0 {
			return false, fmt.Errorf("cannot stat `%s': %w", name, err)
		}
		ms.printf(fmt.Sprintf("cannot open `%s' (%s)", name, errText(err)))
		return true, nil
	}
	did := 0
	comma := func() string {
		did++
		if did > 1 {
			return ", "
		}
		return ""
	}
	if mime == 0 && !silent {
		for _, f := range []struct {
			m    fs.FileMode
			name string
		}{{fs.ModeSetuid, "setuid"}, {fs.ModeSetgid, "setgid"}, {fs.ModeSticky, "sticky"}} {
			if st.Mode()&f.m != 0 {
				ms.printf(comma() + f.name)
			}
		}
	}
	handleMime := func(s string) {
		if mime&MimeType != 0 {
			ms.printf("inode/" + s)
			if mime&MimeEncoding != 0 {
				ms.printf("; charset=")
			}
		}
		if mime&MimeEncoding != 0 {
			ms.printf("binary")
		}
	}
	report := func(mimeName, desc string) {
		switch {
		case mime != 0:
			handleMime(mimeName)
		case silent:
		default:
			ms.printf(comma() + desc)
		}
	}
	ret := true
	mode := st.Mode()
	switch {
	case mode.IsDir():
		report("directory", "directory")
	case mode&fs.ModeCharDevice != 0:
		if ms.flags&Devices != 0 {
			ret = false
			break
		}
		maj, min := deviceNumbers(st)
		report("chardevice", fmt.Sprintf("character special (%d/%d)", maj, min))
	case mode&fs.ModeDevice != 0:
		if ms.flags&Devices != 0 {
			ret = false
			break
		}
		maj, min := deviceNumbers(st)
		report("blockdevice", fmt.Sprintf("block special (%d/%d)", maj, min))
	case mode&fs.ModeNamedPipe != 0:
		// Upstream reports nothing at all for a FIFO when MAGIC_DEVICES
		// is set (magic_file() returns NULL without an error). An empty
		// result helps nobody, so a FIFO is described the same way with
		// and without Devices.
		report("fifo", "fifo (named pipe)")
	case mode&fs.ModeSymlink != 0:
		target, err := os.Readlink(name)
		if err == nil && target == "" {
			// Some file systems allow empty links; readlink(2)
			// returns 0 for them, which upstream treats as a failure.
			err = errEmptyLink
		}
		if err != nil {
			if ms.flags&Error != 0 {
				return false, fmt.Errorf("unreadable symlink `%s': %w", name, err)
			}
			report("symlink", fmt.Sprintf("unreadable symlink `%s' (%s)", name, errText(err)))
			break
		}
		// Let the kernel follow the link. Resolving the target against
		// the directory of name by hand is wrong when that directory is
		// itself reached through a link, and for targets that are not
		// paths at all (/proc/<pid>/fd/N -> "pipe:[123]").
		if _, err := os.Stat(name); err != nil {
			return ms.badLink(err, target)
		}
		report("symlink", "symbolic link to "+target)
	case mode&fs.ModeSocket != 0:
		report("socket", "socket")
	case mode.IsRegular():
		if ms.flags&Devices == 0 && st.Size() == 0 {
			report("x-empty", "empty")
			break
		}
		ret = false
	default:
		ret = false
	}
	if !silent && mime == 0 && did > 0 && !ret {
		ms.printf(" ")
	}
	if ret && silent {
		return false, nil
	}
	return ret, nil
}

func (ms *matchState) badLink(err error, target string) (bool, error) {
	mime := ms.flags & Mime
	if mime&MimeType != 0 {
		ms.printf("inode/symlink")
	} else if mime == 0 {
		if ms.flags&Error != 0 {
			return false, fmt.Errorf("broken symbolic link to %s: %w", target, err)
		}
		ms.printf("broken symbolic link to " + target)
	}
	return true, nil
}
