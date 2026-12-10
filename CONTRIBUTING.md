# Contributing

The rule of this project: the output is libmagic's, and every change is
checked against libmagic itself, not against what we think it does.

Before you send a change:

```
make all                 # vet, test, build
go test -race ./...      # what CI also runs
gofmt -l .               # must print nothing
```

CI runs the same on Linux, macOS and Windows, plus a 32-bit Linux run, the
race detector, and `go vet` for eleven other platforms
(`.github/workflows/ci.yml`). No cgo, and the library never runs an
external program; both are checked or reviewed on every change.

Contents: [what the tests prove](#what-the-tests-prove) ·
[comparing with libmagic](#comparing-with-libmagic) ·
[updating the magic database](#updating-the-magic-database) ·
[fuzzing and benchmarks](#fuzzing-and-benchmarks) ·
[switches](#switches) · [documentation](#documentation)

## What the tests prove

In order of strength:

| Test | What it compares | Needs |
| --- | --- | --- |
| `TestGolden` | every file of `testdata/upstream` and `testdata/regress`, under ten flag sets, through `File` and `Buffer`, against results recorded from libmagic (`testdata/golden/results.tsv`, 1,940 cases) | nothing |
| `TestUpstreamConformance` | upstream's own 88 tests and their expected results | nothing |
| Bound tests (`*_bounds_test.go`, `*_budget_test.go`, `compress_limits_test.go`) | time, reads and allocation on worst-case inputs for CDF, ELF and each decoder | nothing |
| Unit tests per format and for the API | cases whose expected value was produced with libmagic 5.48; the comment on each says so | nothing |
| Examples (`example_test.go`) | the code shown in the package reference | nothing |
| `TestGolden` with `LIBMAGICGO_GOLDEN` | any files of yours | libmagic of the right version, a C compiler |
| `TestUpstreamDiff` | any files of yours against a `file` binary | a `file` binary of the right version |

A new test that pins behaviour should say where its expected value came
from. If it came from libmagic, say which version.

To cover a new case in `TestGolden`, add a file to `testdata/regress`
(named `*.testfile`) and regenerate the golden results.

## Comparing with libmagic

The golden results must come from a libmagic of the version in
`magic/VERSION`: the output depends on the engine, not only on the magic
files.

```mermaid
flowchart LR
    U["make update-magic<br/>FILE_REF=tag"] --> W["magic/Magdir, testdata/upstream,<br/>magic/VERSION replaced together"]
    W --> I["install libmagic of the same version"]
    I --> G["make golden"]
    G --> R["testdata/golden/results.tsv"]
    R --> T["go test<br/>TestGolden, TestUpstreamConformance"]
    T --> C["CI: Linux, macOS, Windows,<br/>race, 386, lint"]
    T -. optional .-> X["wide comparison<br/>on your own files"]
```

Drawn: [docs/img/reference-workflow.svg](docs/img/reference-workflow.svg)

**Regenerate the golden results** (after `make update-magic`, or after
adding a file to `testdata/regress`). You need a C compiler and libmagic
with its headers:

```
# macOS with Homebrew
LIBMAGIC_PREFIX="$(brew --prefix libmagic)" make golden

# elsewhere: point LIBMAGIC_PREFIX at the install prefix, or leave it
# unset if the compiler finds magic.h and libmagic by itself
make golden
```

On this tree the command reproduces `results.tsv` byte for byte; a diff
after running it means the installed libmagic is not the version in
`magic/VERSION`.

**Compare on your own files.** Build the reference program, record what
libmagic says, then run the test against the recording:

```
cc -I"$LIBMAGIC_PREFIX/include" -o /tmp/ref scripts/golden/ref.c \
    -L"$LIBMAGIC_PREFIX/lib" -lmagic
LC_ALL=C TZ=UTC /tmp/ref "$PWD/magic/Magdir" /some/files/* > /tmp/mine.tsv
LIBMAGICGO_GOLDEN=/tmp/mine.tsv go test -run TestGolden
```

`ref` compiles the magic files of this repository, so the magic database
installed with that libmagic does not matter.

**Compare with a `file` binary** instead:

```
LIBMAGICGO_UPSTREAM="/path/to/file -m /path/to/magic.mgc" \
LIBMAGICGO_DIFF_FILES=files.txt LIBMAGICGO_DIFF_FLAGS="-z" \
go test -run TestUpstreamDiff -v
```

`files.txt` has one path per line. Flags understood: `-z -Z -k -i --mime
--mime-type --mime-encoding --extension --apple -r -L -s` and `-e <test>`.

## Updating the magic database

`magic/Magdir` and `testdata/upstream` are copied verbatim from the
upstream repository by a script; `magic/VERSION` records the ref and the
commit.

```
make update-magic                    # newest FILE<major>_<minor> release tag
make update-magic FILE_REF=FILE5_46  # a specific tag
make update-magic FILE_REF=master    # any branch or commit
```

The script copies exactly the fragments listed in the `Makefile.am` of
upstream's `magic` directory, which is what upstream compiles into
`magic.mgc`. It assembles the new files next to their destination and
swaps them in at the end, so a failure leaves the tree as it was.

After an update, regenerate the golden results with the matching libmagic
(above). Until you do, `TestGolden` fails.

## Fuzzing and benchmarks

```
go test -run '^$' -fuzz FuzzCDF -fuzztime 60s
go test -run '^$' -fuzz FuzzELF -fuzztime 60s
go test -run '^$' -fuzz FuzzDecompressors -fuzztime 60s

go test -run '^$' -bench . -benchmem
```

The fuzz targets assert the resource bounds on every input, not only the
absence of panics. Run the one for the code you changed.

## Switches

| Variable | Used by | Effect |
| --- | --- | --- |
| `LIBMAGIC_PREFIX` | `make golden` | install prefix of libmagic (`include/`, `lib/`) |
| `CC` | `make golden` | C compiler, default `cc` |
| `FILE_REF` | `make update-magic` | upstream tag, branch or commit; default `latest` |
| `FILE_REPO` | `scripts/update-magic.sh` | upstream repository URL |
| `LIBMAGICGO_GOLDEN` | `TestGolden` | another file of recorded results to check |
| `LIBMAGICGO_UPSTREAM`, `LIBMAGICGO_DIFF_FILES`, `LIBMAGICGO_DIFF_FLAGS` | `TestUpstreamDiff` | see above |
| `LIBMAGICGO_NO_TIME_BOUNDS` | decoder worst-case tests | skip the 3 s time bounds on a slow machine; they are already skipped under the race detector and on 32-bit |
| `ELF_WRITE_FIXTURES` | `TestELFNoteWindow` | directory to write the test's ELF inputs to, to run libmagic on them |

## Running Linux and 32-bit locally

CI covers them. To reproduce a failure without pushing, any Go container
works:

```
docker run --rm -v "$PWD":/src:ro -w /src -e GOFLAGS=-buildvcs=false \
    golang:1.25 sh -c 'go test ./... && GOARCH=386 go test ./...'
```

On an arm64 machine use `GOARCH=arm` for the 32-bit run.

## Documentation

- The package reference (doc comments in `magic.go`) is the home of every
  option, flag and default. Other pages link to it and do not copy it.
- Differences from libmagic are listed in one place:
  [docs/compatibility.md](docs/compatibility.md). A change that adds one
  adds a row there and an entry in [CHANGELOG.md](CHANGELOG.md).
- Words: **libmagic** is the C library, **`file`** the program,
  **upstream** the project. The **read limit** is `WithBytesMax`. A
  **magic file** is one source file; the **database** is what is loaded.
- Diagrams are Mermaid blocks in the Markdown files; GitHub draws them.
  `scripts/docs/diagrams.py` checks that they use only a strict subset of
  the syntax and draws each with Graphviz into `docs/img/`, for viewers
  that do not draw Mermaid. After changing a diagram run `make diagrams`
  (needs `dot`) and look at the picture; CI runs
  `scripts/docs/diagrams.py --check`, which fails if a diagram is
  malformed or its image is out of date.
- A result or an error text quoted in `docs/usage.md` is produced by
  `docs_test.go`, which also checks that the page shows it. Add a case
  there when you document a new one.
- `scripts/docs/links.py` checks that every relative link, and every
  path a page mentions, exists. `make docs` runs both scripts, as CI does.
- Audits are kept in [docs/audits](docs/audits/README.md).
