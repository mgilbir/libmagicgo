package magic

import (
	"bufio"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestUpstreamDiff compares this package with an upstream file(1) binary
// on a list of files. It only runs when asked to:
//
//	LIBMAGICGO_UPSTREAM=/path/to/file \
//	LIBMAGICGO_DIFF_FILES=list.txt \
//	[LIBMAGICGO_DIFF_FLAGS="-z --mime"] \
//	go test -run TestUpstreamDiff -v
//
// LIBMAGICGO_UPSTREAM may contain arguments, e.g. "file -m magic.mgc".
// The list file has one path per line. Upstream runs with LC_ALL=C and
// TZ=UTC, the package with time.UTC, so that output is comparable.
// Supported flags: -z -Z -k -i --mime --mime-type --mime-encoding
// --extension --apple -r -L -s, and -e <test>.
func TestUpstreamDiff(t *testing.T) {
	upstream := strings.Fields(os.Getenv("LIBMAGICGO_UPSTREAM"))
	list := os.Getenv("LIBMAGICGO_DIFF_FILES")
	if len(upstream) == 0 || list == "" {
		t.Skip("set LIBMAGICGO_UPSTREAM and LIBMAGICGO_DIFF_FILES to compare with upstream file(1)")
	}
	args := strings.Fields(os.Getenv("LIBMAGICGO_DIFF_FLAGS"))
	flags, err := diffFlags(args)
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(WithFlags(flags), WithLocation(time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(list)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var files []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if p := sc.Text(); p != "" {
			files = append(files, p)
		}
	}

	type result struct{ file, up, got string }
	var (
		mu    sync.Mutex
		diffs []result
		wg    sync.WaitGroup
		work  = make(chan string)
	)
	for i := 0; i < runtime.NumCPU(); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				cmd := exec.Command(upstream[0], append(append(append([]string{}, upstream[1:]...), append([]string{"-b"}, args...)...), "--", p)...)
				cmd.Env = append(os.Environ(), "LC_ALL=C", "TZ=UTC")
				out, _ := cmd.CombinedOutput()
				up := strings.TrimSuffix(string(out), "\n")
				got, err := m.File(p)
				if err != nil {
					got = err.Error()
				}
				if got != up {
					mu.Lock()
					diffs = append(diffs, result{p, up, got})
					mu.Unlock()
				}
			}
		}()
	}
	for _, p := range files {
		work <- p
	}
	close(work)
	wg.Wait()
	for _, d := range diffs {
		t.Errorf("%s\n  upstream: %s\n  libmagicgo: %s", d.file, d.up, d.got)
	}
	t.Logf("%d files, %d differences", len(files), len(diffs))
}

func diffFlags(args []string) (Flags, error) {
	var f Flags
	exclude := map[string]Flags{
		"cdf": NoCheckCDF, "compress": NoCheckCompress, "csv": NoCheckCSV,
		"elf": NoCheckELF, "encoding": NoCheckEncoding, "json": NoCheckJSON,
		"simh": NoCheckSIMH, "soft": NoCheckSoft, "tar": NoCheckTar,
		"text": NoCheckText, "ascii": NoCheckText,
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-z":
			f |= Compress
		case "-Z":
			f |= Compress | CompressTransp
		case "-k":
			f |= Continue
		case "-i", "--mime":
			f |= Mime
		case "--mime-type":
			f |= MimeType
		case "--mime-encoding":
			f |= MimeEncoding
		case "--extension":
			f |= Extension
		case "--apple":
			f |= Apple
		case "-r":
			f |= Raw
		case "-L":
			f |= Symlink
		case "-s":
			f |= Devices
		case "-e":
			i++
			if i == len(args) {
				return 0, errUsage("-e needs an argument")
			}
			x, ok := exclude[args[i]]
			if !ok {
				return 0, errUsage("unknown test " + args[i])
			}
			f |= x
		default:
			return 0, errUsage("unsupported flag " + args[i])
		}
	}
	return f, nil
}

type errUsage string

func (e errUsage) Error() string { return string(e) }
