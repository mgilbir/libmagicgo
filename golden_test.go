package magic

import (
	"bufio"
	"os"
	"strings"
	"testing"
	"time"
)

// goldenFlags maps the flag set names used by scripts/golden/ref.c to
// the flags of this package.
var goldenFlags = map[string]Flags{
	"default":            0,
	"mime":               Mime,
	"mime-type":          MimeType,
	"mime-encoding":      MimeEncoding,
	"extension":          Extension,
	"apple":              Apple,
	"continue":           Continue,
	"continue-mime":      Continue | Mime,
	"continue-extension": Continue | Extension,
	"raw":                Raw,
}

var goldenUnescape = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t")

// TestGolden compares the package with what the C libmagic returns for
// every file of testdata/upstream and testdata/regress, under several flag
// sets, through both File and Buffer. The expected results are recorded in
// testdata/golden/results.tsv by scripts/golden/generate.sh.
// LIBMAGICGO_GOLDEN names another file of recorded results to check.
func TestGolden(t *testing.T) {
	path := "testdata/golden/results.tsv"
	if p := os.Getenv("LIBMAGICGO_GOLDEN"); p != "" {
		// Results recorded by scripts/golden/ref.c for other files,
		// to compare on a corpus of your own.
		path = p
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	magics := map[string]*Magic{}
	for name, fl := range goldenFlags {
		m, err := New(WithFlags(fl), WithLocation(time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		magics[name] = m
	}

	cases := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), "\t", 4)
		if len(parts) != 4 {
			t.Fatalf("malformed golden line %q", sc.Text())
		}
		mode, set, file, want := parts[0], parts[1], parts[2], goldenUnescape.Replace(parts[3])
		m, ok := magics[set]
		if !ok {
			t.Fatalf("unknown flag set %q in golden file", set)
		}
		var got string
		switch mode {
		case "file":
			got, err = m.File(file)
		case "buffer":
			var data []byte
			if data, err = os.ReadFile(file); err == nil {
				got, err = m.Buffer(data)
			}
		default:
			t.Fatalf("unknown mode %q in golden file", mode)
		}
		if err != nil {
			got = "ERR: " + err.Error()
		}
		cases++
		if got != want {
			t.Errorf("%s %s %s\n got: %q\nwant: %q", mode, set, file, got, want)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if cases == 0 {
		t.Fatal("no golden cases")
	}
}
