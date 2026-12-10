# libmagicgo documentation audit — 2026-12-10

**Verdict.** What the docs say is mostly true: eight checked claims fail (section 3) and every other claim I ran or traced holds. The problem is shape. One 237-line README serves three audiences, the list of deliberate differences from libmagic is spread over six places, and nothing is drawn. Five statements are wrong or stale (D2, D7, D8, D9, D24), and the result and error contracts a caller needs most are not written down at all (D5, D6).

**Status of the findings.** The findings below describe commit `d6dccc3`. After the audit, the changes it proposes were made and sent as a stack of pull requests; this report is part of that stack. Sections 1 to 7 are as written during the audit, with four changes made afterwards and marked as such: D7 was reproduced by running it, D24 was found while drawing the diagrams, section 2 gained "As implemented", and the diagrams of section 5 were replaced by their corrected versions.

| Finding | Status | Where |
|---|---|---|
| D1 | Done | `docs/compatibility.md` is the one list; README and godoc link to it |
| D2 | Done | godoc of `Continue`; split example in `docs/usage.md` |
| D3 | Done | README cut from 237 to 84 lines; content moved to `docs/usage.md`, `docs/compatibility.md`, `docs/untrusted-input.md`, `docs/architecture.md`, `CONTRIBUTING.md` |
| D4 | Done; diagrams checked, rendered with Graphviz and with Mermaid, and looked at | `docs/architecture.md`, `CONTRIBUTING.md`, `docs/img/`, `scripts/docs/diagrams.py`; see "Checks made after the changes" |
| D5 | Done | `docs/usage.md`, "What a result looks like"; every value was run |
| D6, D7 | Done | `docs/usage.md`, "Errors"; godoc of `File` and `LoadError` |
| D8, D21 | Done | Makefile, `scripts/update-magic.sh` header, `CONTRIBUTING.md` |
| D9, D11 | Done | `CONTRIBUTING.md` |
| D10, D17 | Done | README |
| D12 | Done | `docs/audits` is committed: status header on the code audit, `docs/audits/README.md` as the index (open question 1) |
| D13, D18, D19 | Done | README links to the reference; package overview, `NoCheck*`, `LoadError` documented; time zone in `docs/usage.md` |
| D14 | Done | `docs/untrusted-input.md`. The maintainer decided against a `SECURITY.md` (open question 6) |
| D15 | Done | `docs/usage.md`, "Your own magic files". `WithMagicFiles()` with no path is now an error, `magic: no magic file given` (open question 3) |
| D16 | Done | terms defined in `docs/compatibility.md` and `CONTRIBUTING.md` and used in the new pages |
| D20 | Done | `CHANGELOG.md` |
| D24 | Done | found while drawing; `docs/architecture.md`, `docs/usage.md`, `docs/untrusted-input.md`, `docs/compatibility.md` |
| D22 | Done as far as wording goes | the headers of `inflate.go` and `lzmadec.go` and `NOTICE` now say the same thing: not translations of upstream code, distributed with the port under the upstream terms. Whether to put them under the project's own copyright instead is still the maintainer's call (open question 4) |
| D23 | Done | the sentence naming GNU `gzip` as the reference was not carried over; `docs/compatibility.md` claims a match for valid data only and calls the error text approximate (open question 7) |

One fact was established only while writing the new pages: a magic rule with a back-reference does not fail to load. It loads with a warning and never matches (checked by loading one). The new pages say so.

**Checks made after the changes.**

- *Diagrams, structure.* `scripts/docs/diagrams.py` parses each Mermaid block in the docs with a strict grammar (only a `flowchart` header, labelled nodes, `&` lists and three link forms; every label double-quoted or free of punctuation; no keyword as a node name; no unlabelled node), converts it to Graphviz and draws it into `docs/img/`. The first strict run flagged nine labels, which were quoted. `--check` runs in CI and fails on a malformed diagram or a stale image.
- *Diagrams, in Mermaid itself.* The Mermaid command-line renderer is not installed and running it in a container was refused by the session's permission rules. A copy of the Mermaid library already on this machine (the one bundled with a draw.io editor extension; it does not report its version) was loaded in headless Chrome instead, with no download. It rendered all five diagrams of the docs and the five blocks of section 5 without error: 18 nodes and 19 links, 18 and 23, 15 and 17, 11 and 11, 8 and 7, the same counts as the script. A deliberately malformed block (`A[open (x)] --> end`) was rejected with a parse error by the same setup, so a pass means something.
- *Diagrams, looked at.* Every diagram was looked at whole in both renderings. Looking found what no text check had. In the Graphviz drawings: the lookup diagram was unreadable (six identical dashed arrows; redrawn with one), and two boxes were wrong (D24, and a compiled `.mgc` shown as a separate error when it is a `LoadError`). In Mermaid's own layout: in the source map the arrow from `match.go` to `regex.go` ran behind the `elf.go` box and read as coming from it, and in the file-access diagram the two "Error flag?" branches crossed with their yes/no labels detached. Both were fixed by reordering lines, with no change to nodes or links, then rendered and looked at again.
- *Section 5.* The five blocks there were replaced by the corrected diagrams and are identical to the ones in `docs/architecture.md` and `CONTRIBUTING.md` (compared by script); the audit-time drafts, three of which had the defects just listed, are gone.
- *D7.* Reproduced on Linux (section 3).
- *Keeping it true.* Three checks were added so that the same kinds of finding do not come back. `docs_test.go` produces every result and error text that `docs/usage.md` quotes and fails if the page does not show it (D2, D5, D6, D7, D24 were of this kind). `scripts/docs/links.py` fails on a link, heading or path that does not exist (D11, D12, D17). `scripts/docs/diagrams.py --check` fails on a malformed, stale or unlisted diagram (D4). All three run in CI.
- *Lead of each document.* The opening of every page was read again in its final form:

| Document | Lines | Opens with | Longest section |
|---|---|---|---|
| `README.md` | 84 | what it is, when to reach for it, install, quickstart, then five facts | 33 lines |
| `docs/usage.md` | 211 | purpose, then a complete 12-line example; reference tables after | 51 lines |
| `docs/compatibility.md` | 112 | the aim and what the page is for, the three terms, then the differences table; the verification figures were moved to the end | 54 lines |
| `docs/untrusted-input.md` | 63 | the guarantee and the caller's duties in two sentences, then a setup to copy; the limits table after | 20 lines |
| `docs/architecture.md` | 153 | the one-sentence model of a lookup and who should read the page; diagrams after; rationale last | 37 lines |
| `CONTRIBUTING.md` | 185 | the rule, then the three commands to run before sending a change; procedures after; switches table near the end | 60 lines |
| `CHANGELOG.md` | 46 | newest first | 31 lines |
| `docs/audits/README.md` | 9 | what an audit is and the warning to read its status | 9 lines |

Scope: commit `d6dccc3` (tag `v0.1.0`), magic database `FILE5_48`. Read in full: `README.md`, `NOTICE`, `Makefile`, `scripts/*`, `.github/workflows/ci.yml`, the package documentation (`go doc -all`), the header of every Go file, `example_test.go`, the doc comments of the test files that are entry points for maintainers, the v0.1.0 release notes, the repository description, and `docs/audits/codebase-audit-2026-12-10.md`. There are no diagrams, ADRs, CONTRIBUTING, CHANGELOG or `specs/` in the repository.

Not checked: how the package page renders on pkg.go.dev (not fetched), and the diagrams on github.com itself: the branch is not pushed, and GitHub's Mermaid version may differ from the local copy used (see "Checks made after the changes").

---

## 1. Summary

| ID | Severity | Document | Issue | Status |
|---|---|---|---|---|
| D1 | High | README, godoc, release notes | "Same output as libmagic" is claimed up front; the deliberate differences are spread over six places and four are not in the README, although the release notes say all are | CONFIRMED |
| D2 | High | godoc `Continue` | Separator documented as `"\n- "`; the default output contains the six characters `\012- ` | CONFIRMED |
| D3 | High | README | One file for users, integrators and maintainers; four doc modes mixed; `## Status` swallows six unrelated sections | CONFIRMED |
| D4 | High | (missing) | No architecture doc and no diagram: the order of the checks, what each `NoCheck*` flag removes and the file-access path exist only in code | CONFIRMED |
| D5 | High | README, godoc | Result vocabulary undocumented: how a caller recognises "unknown", "empty", a compressed result | CONFIRMED |
| D6 | High | README, godoc | Error contract undocumented: which errors each entry point returns and how to test for them | CONFIRMED |
| D7 | Medium | README, godoc `File` | "A file that cannot be examined is not an error" is false for read and stat-after-open failures, which are always Go errors | CONFIRMED |
| D8 | Medium | README:54, Makefile:2, update-magic.sh:8 | "newest `FILE5_*` release tag": the script now takes the newest `FILE<major>_<minor>` | CONFIRMED |
| D9 | Medium | README:8, :64 | "The upstream tests are the main gate" is stale: `TestGolden` (1,940 cases) and CI are the gate | CONFIRMED |
| D10 | Medium | README | No install line, Go version or platform list near the top; "It needs Go 1.25" is ambiguous and at the bottom | CONFIRMED |
| D11 | Medium | README "Comparing with upstream" | Maintainer how-to has a missing step (`./ref` is never built), is macOS-only, and four switches are undocumented | CONFIRMED |
| D12 | Medium | tests, git history, `docs/audits` | Tracked tests and commit messages cite an audit document that is untracked; that document describes the code before the fixes and says so nowhere | CONFIRMED |
| D13 | Medium | README "Options" | Partial copy of the API reference; omits five exported symbols; no link to the generated reference or the examples | CONFIRMED |
| D14 | Medium | README "Untrusted files" | States limits but not what the caller must do; "the context variants put a time limit on top" overstates; no SECURITY.md | CONFIRMED |
| D15 | Medium | README | No how-to for custom magic (precedence, warnings, load errors); `WithMagicFiles()` with no paths silently uses the embedded database | CONFIRMED |
| D16 | Medium | all | One concept, several names: upstream / libmagic / file(1) / the reference; bytes limit / output limit; magic database / files / source / definitions | CONFIRMED |
| D17 | Low | README | No table of contents, no internal links, one external link | CONFIRMED |
| D18 | Low | godoc | Thin package overview; "Default limits" heads a single constant; `NoCheck*` and `LoadError.Warnings` undocumented | CONFIRMED |
| D19 | Low | README "Options" | Default of `WithLocation` (`time.Local`) not stated: date output depends on the machine's time zone | CONFIRMED |
| D20 | Low | (missing) | No CHANGELOG; verification figures live only in the release notes | CONFIRMED |
| D21 | Low | update-magic.sh header | "Files written" omits `testdata/upstream/COPYING` | CONFIRMED |
| D22 | Low | NOTICE vs `inflate.go`, `lzmadec.go` | NOTICE calls them new decoders; their headers carry the upstream copyright and say "Go port" | PLAUSIBLE |
| D23 | Low | README:88 | "The reference is upstream … with GNU `gzip`": the `.Z` comparison was made against BSD `uncompress` | PLAUSIBLE |
| D24 | Medium | README:180-182 | "A FIFO … gets 600 ms to deliver data": a FIFO is described without being read unless `Extension` or `Apple` is set; with those flags a directory is a read error. Found after the audit, while drawing; numbered last for that reason | CONFIRMED |

Counts: 6 High, 11 Medium, 7 Low.

---

## 2. Doc map

### Current

| Document | Words | Audience it serves | How it is found |
|---|---|---|---|
| `README.md` | 1,736 | everyone | repository front page |
| Package documentation (`magic.go`) | ~1,100 | integrators | `go doc`, pkg.go.dev; not linked from README |
| `example_test.go` (7 examples) | n/a | integrators | pkg.go.dev only; not mentioned anywhere |
| `NOTICE`, `LICENSE`, `magic/COPYING` | n/a | licence reviewers | README "License" |
| `Makefile`, `scripts/update-magic.sh`, `scripts/golden/*` headers | n/a | maintainers | README mentions the commands |
| Test file headers (`golden_test.go`, `upstream_diff_test.go`, `conformance_test.go`) | n/a | maintainers | partly repeated in README |
| `.github/workflows/ci.yml` | n/a | maintainers | not mentioned anywhere |
| v0.1.0 release notes | ~300 | adopters | GitHub releases |
| `docs/audits/codebase-audit-2026-12-10.md` | 6,284 | maintainers | untracked; cited by tracked tests |

README outline today (the heading levels are the finding, see D3):

```
# libmagicgo
### Options                 <- H3 directly under H1
## Magic database           <- maintainer task, second thing a user sees
## Status
### Compressed files
### Implementation notes
### Untrusted files         <- security, filed under "Status"
### File, Buffer and Reader <- core API behaviour, filed under "Status"
### Comparing with upstream <- maintainer task
### Why not purego / cgo?   <- rationale
## Dependencies
## License
```

### Proposed

| Document | Purpose | Audience | Source |
|---|---|---|---|
| `README.md` (about 80 lines) | What it is, install, 20-line quickstart, the five things every caller must know, links to the rest | newcomer | keep intro; move the rest |
| `docs/usage.md` | How-to: choose `File` / `Buffer` / `Reader`; read a result; handle errors; add your own magic; set limits and a deadline | integrator | README "File, Buffer and Reader", "Options"; new content for D5, D6, D15 |
| `docs/compatibility.md` | Explanation and reference: the one list of differences from libmagic, by category, plus compressed formats | adopter coming from libmagic | README "Compressed files", "Implementation notes", parts of "Untrusted files"; godoc notes; release notes |
| `docs/untrusted-input.md` (or `SECURITY.md` plus a section) | Limits table, what the caller must still do, how to report a problem | operator | README "Untrusted files" |
| `docs/architecture.md` | Diagrams of section 5, source file map, why a native port | maintainer | new; README "Why not purego / cgo?" |
| `CONTRIBUTING.md` | Tests and what each one proves, golden and upstream-diff procedures, fuzzing, benchmarks, switches, CI jobs, updating the database | maintainer | README "Magic database", "Comparing with upstream"; test headers |
| `CHANGELOG.md` | Per release: changes and behaviour changes | adopter | release notes |
| `docs/audits/README.md` | Index of audits with a status line each | maintainer | new (D12) |
| Package documentation | Reference; canonical home for options, flags, defaults | integrator | extend overview (D18) |

### As implemented

The tree follows the proposal with two deviations: there is no `SECURITY.md` (the maintainer decided against one), and the glossary is a paragraph in `docs/compatibility.md` and in `CONTRIBUTING.md`, not a page.

```
README.md                    84 lines   newcomer: what, install, quickstart, five facts, routing table
CONTRIBUTING.md             185 lines   maintainer: tests, comparison with libmagic, database update, fuzzing, switches
CHANGELOG.md                 46 lines   adopter: changes per release
docs/
  usage.md                  211 lines   integrator: entry points, results, errors, own magic files, limits
  compatibility.md          112 lines   adopter from libmagic: the one list of differences; compressed formats
  untrusted-input.md         63 lines   operator: setup, duties, what is bounded
  architecture.md           153 lines   maintainer: four diagrams, source map, why native
  img/*.svg, *.dot                      the five diagrams as drawn by scripts/docs/diagrams.py
  audits/
    README.md                           index with a status per audit
    codebase-audit-2026-12-10.md        closed; status header added
    docs-audit-2026-12-10.md            this report
magic.go (package reference)            integrator: options, flags, defaults; overview extended
scripts/docs/diagrams.py                maintainer: checks the diagrams and draws them; `make diagrams`, CI
scripts/docs/links.py                   maintainer: checks links and paths; `make docs`, CI
docs_test.go                            maintainer: checks the results and errors the pages quote
```

Where each section of the old README went:

| Old README section | New home |
|---|---|
| intro, example | `README.md` |
| Options | package reference; limits table in `docs/usage.md` |
| Magic database | `CONTRIBUTING.md`, "Updating the magic database" |
| Status (implemented list) | `docs/compatibility.md`, "What is implemented"; two lines in `README.md` |
| Compressed files | `docs/compatibility.md` |
| Implementation notes | `docs/compatibility.md` (differences tables, "How things are done"); escaping also in `docs/usage.md` |
| Untrusted files | `docs/untrusted-input.md` |
| File, Buffer and Reader | `docs/usage.md`, "Choosing an entry point" and "Errors" |
| Comparing with upstream | `CONTRIBUTING.md`, "Comparing with libmagic" |
| Why not purego / cgo? | `docs/architecture.md`, "Why a native implementation" |
| Dependencies, License | `README.md` |

One sentence was not carried over: "The reference is upstream built with … GNU `gzip` and `lz4` installed" (D23).

Splits: README into five documents. Merges: the test-header instructions and the README maintainer sections into `CONTRIBUTING.md`; the four homes of "differences from libmagic" into `docs/compatibility.md`.

---

## 3. Drift verification

Checks were run in a scratch module that imports the package from the working tree, on macOS arm64, Go 1.27.4.

### Claims that fail

| ID | Claim | Check | Result |
|---|---|---|---|
| D2 | godoc: `Continue` reports all matches "separated by `"\n- "`" | `m.WithFlags(magic.Continue).Buffer(png)` | `PNG image data, 1 x 1, 8-bit/color RGB, non-interlaced\012- data`: a backslash and `012`, not a newline. A newline appears only with `Raw` |
| D1 | Release notes: deliberate differences are "all described in the README" | `grep -n "on its own\|MAGIC_ERROR\|Invalid datetime\|\*Bad\*\|fifo (named pipe)" README.md` | no match. `CompressTransp` alone, `Error` versus `MAGIC_ERROR`, the bad-date markers and FIFO-with-`Devices` are only in godoc or code comments |
| D7 | README:174 and godoc `File`: a file that cannot be examined is described in the result, error nil | read `magic.go:671-693`; then `File("/proc/self/mem")` with `Devices`, with and without `Error`, in a Linux container (a read at offset 0 of that file fails with EIO) | both return an empty result and the error ``cannot read `/proc/self/mem': read /proc/self/mem: input/output error`` |
| D8 | README:54 `# newest FILE5_* release tag`; Makefile:2; script header line 8 | read `scripts/update-magic.sh:24-31`; ran the tag pipeline against upstream | pattern is `FILE[0-9]*_[0-9]*`, sorted by major then minor. Today it still yields `FILE5_48` |
| D9 | README:64 "The upstream tests are the main gate" | `go test -run TestUpstreamConformance -v`; `wc -l testdata/golden/results.tsv` | 88 cases against 1,940 in `TestGolden`; CI, added in v0.1.0, is not mentioned |
| D11 | README:202 `./ref "$PWD/magic/Magdir" …` | followed the section literally | there is no `ref` binary and no build command in the README; it has to be inferred from `generate.sh:32` |
| D21 | Script header: list of files written | `ls testdata/upstream \| grep COPYING` | file is written, not listed |
| D24 | README:180: "a FIFO or (with `Devices`) a device gets 600 ms to deliver data" | read `fsmagic.go:91-96`, `:133`; `File(dir)` with `Extension`, `Apple`; the same call in libmagic 5.48 | a FIFO is reported as `fifo (named pipe)` by the file-system step and not opened, except with `Extension` or `Apple`, when that step reports nothing. With those flags `File` on a directory returns ``cannot read `…': … is a directory``; libmagic returns the same error |

### Behaviour no document mentions

| ID | Behaviour | Check | Result |
|---|---|---|---|
| D5 | Unknown content | `Buffer` on six arbitrary bytes under four flag sets | `data` / `application/octet-stream; charset=binary` / `???` / `UNKNUNKN` |
| D5 | Empty and one-byte input | `Buffer(nil)`, `Buffer("a")` | `empty` and `application/x-empty; charset=binary`; `very short file (no magic)` |
| D5 | Empty file through `File` | read `fsmagic.go` | MIME is `inode/x-empty`, not `application/x-empty` as through `Buffer` |
| D5 | Compressed content with `Mime` | `Buffer(gzip)` with `Compress\|Mime` | `text/plain; charset=us-ascii compressed-encoding=application/gzip; charset=binary` |
| D6 | Missing magic file | `New(WithMagicFiles("nope.magic"))` | plain wrapped error ``magic: cannot read magic file `…': stat …``, not a `*LoadError` |
| D6 | Invalid option values | `WithBytesMax(0)`, `WithIndirectMax(-1)` | `magic: bytes max must be positive`, `magic: indirect max must be positive` |
| D15 | `WithMagicFiles()` with no paths | `New(WithMagicFiles())` | nil error; the embedded database is used |
| D11 | Test switches | `grep Getenv *_test.go`, script sources | `LIBMAGICGO_NO_TIME_BOUNDS`, `ELF_WRITE_FIXTURES`, `FILE_REPO`, `CC` appear in no reader-facing document |
| D11 | Fuzz targets and benchmarks | `grep "^func Fuzz\|^func Benchmark"` | `FuzzCDF`, `FuzzELF`, `FuzzDecompressors`, four benchmarks; none mentioned |

### Claims that hold

| Claim | Check | Result |
|---|---|---|
| README intro example and its four results | ran the four calls on a real JPEG, PNG and text file | all four match |
| "parsed once on first use, about 20 ms" | timed first call and a second `New()` | 23 ms, then 72 µs |
| Defaults: 7 MiB, indirect 50, name 150, regex 8192 | `magic.go:91-94` | match |
| "600 ms" for FIFOs and devices | `nonRegularWait` | match |
| ELF: 8 MiB, 131,072 reads, `can't read elf section at N` | `elf.go:75-76`, `:1331` | match |
| CDF: 24 times the input plus 64 KiB | `cdf.go:38`, enforced in `cdf_bounds_test.go:231` | match |
| Output limits 1,024 bytes and 1 MiB, error text | `match.go:134-136` | match |
| "ten flag sets" | `scripts/golden/ref.c`, distinct values in `results.tsv` | 10 |
| `make all`, `make golden` | ran both | pass; `make golden` reproduces `results.tsv` byte for byte |
| `make update-magic FILE_REF=FILE5_48` | run during v0.1.0 work | tree unchanged |
| Back-references not supported | `regex.go:76` | error "back references are not supported" |
| compress(1) data reported twice | `Buffer(.Z)` with `Compress` | `ASCII text (compress'd data 16 bits), ASCII text (compress'd data 16 bits)` |
| Symbolic link described as a link unless `Symlink` | `File(link)` with and without the flag | `symbolic link to notes.txt`; `ASCII text` |
| Flags without a counterpart are ignored | `WithFlags(0x1\|0x40\|0x80)` | normal result |
| `Header` and `Localstuff` are copied | `ls magic/Magdir` | present |
| Dependency: BSD 3-Clause, xxhash MIT, Go 1.25 | module `LICENSE`, `zstd/internal/xxhash/LICENSE.txt`, `go.mod` | match |
| NOTICE: ported files name their source | header of each of the eight files | match |
| `LIBMAGICGO_UPSTREAM`, `_DIFF_FILES`, `_DIFF_FLAGS`, `_GOLDEN` | `grep Getenv` | all four exist |

---

## 4. Findings by category

### 4.1 Drift and inaccuracy

**D1 — Differences from libmagic have no single home** · High · CONFIRMED · README:6-8, :81-159; godoc `Error`, `CompressTransp`; release notes

- Reader scenario: someone replacing libmagic asks "where will my output change?". The README opens with "byte-for-byte the same output". To answer, they must read "Compressed files", "Implementation notes", "Untrusted files", "File, Buffer and Reader", the godoc of two flags and the release notes, and they still miss two items.
- Not in the README at all: `CompressTransp` works without `Compress`; `Error` also covers unopenable files, unlike `MAGIC_ERROR`; a FILETIME past year 9999 prints `*Bad* 0x…` or `*Invalid datetime*`; a FIFO with `Devices` is described where libmagic returns nothing.
- The release notes state the README describes them all.
- Direction: one `docs/compatibility.md` with a table: behaviour, libmagic, this package, why. Everything else links to it. Qualify the opening sentence: "the same output, except for the documented differences".

**D2 — `Continue` separator** · High · CONFIRMED · `magic.go` doc of `Continue`

- Reader scenario: a caller splits the result on `"\n- "` as documented. Nothing is split, because the default output escapes the newline to `\012`.
- Direction: document both forms: `\012- ` by default, a real newline with `Raw`. Add an example that splits correctly.

**D7 — "Not an error" has exceptions** · Medium · CONFIRMED · README:174-178, godoc `File`

- Reader scenario: a caller relies on "without `Error`, the error is nil for a file that cannot be examined" and does not check `err`. A read failure on an opened file returns an error and an empty string.
- Direction: say which failures are described in the result (stat, open, link) and which are always errors (read, stat after open). This belongs in the error table of D6.

**D8 — `FILE5_*`** · Medium · CONFIRMED · README:54, Makefile:2, `scripts/update-magic.sh:8`

- Reader scenario: a maintainer reads that `latest` means the newest 5.x release and is surprised when a 6.x database arrives.
- Direction: "newest `FILE<major>_<minor>` release tag" in all three places; better, state it once in `CONTRIBUTING.md` and let the Makefile comment point there.

**D9 — The main gate** · Medium · CONFIRMED · README:8, :64

- Reader scenario: a contributor runs only `TestUpstreamConformance`, as told, and believes the change is safe.
- Direction: describe the gates in order of strength: CI (seven jobs), `TestGolden`, the upstream tests, then the optional wide comparison.

**D24 — When a FIFO is read** · Medium · CONFIRMED · README:180-182

- Reader scenario: an operator reads that a FIFO "gets 600 ms to deliver data" and expects content from it. Without `Extension` or `Apple` nothing is read: the result is `fifo (named pipe)`.
- The same flags make `File` on a directory return a read error, which no document mentioned.
- Direction: say when a FIFO is read; add the directory case to the error table. Both are done in the new pages.

**D21 — Files written by the update script** · Low · CONFIRMED · `scripts/update-magic.sh:10-18`

- Direction: add `testdata/upstream/COPYING` to the list.

**D23 — Reference for `.Z`** · Low · PLAUSIBLE · README:87-88

- The README names GNU `gzip` as the reference for the formats upstream sends to external programs. The `.Z` comparison during the v0.1.0 work used BSD `uncompress` only.
- Direction: verify against GNU gzip, or say which program each format was compared with.

### 4.2 Inverted pyramid

**D10 — What a newcomer needs first is last or absent** · Medium · CONFIRMED · README

- Reader scenario: a newcomer wants to install and know if their platform works. There is no `go get` line. The Go version is in the last-but-one section, in a sentence whose subject could be the dependency. Platforms (Linux, macOS, Windows, 32-bit) are only in the release notes.
- The second section a user meets is "Magic database", a maintainer task.
- Direction: open with what it is, then install and requirements, then the quickstart, then five facts: missing files, `File` versus `Buffer`, escaping, limits, differences. Everything else by link.

### 4.3 Sizing and decomposition

**D3 — One README, three audiences** · High · CONFIRMED · README

- Reader scenario: a maintainer six months on looks for "how do I regenerate the golden file". It is under `## Status` → `### Comparing with upstream`, between a security section and a rationale.
- The four modes are interleaved: reference (options table), explanation (implementation notes, why not cgo), how-to (update, golden, diff) and what little tutorial there is.
- The outline is broken: `### Options` hangs directly under the title; `## Status` owns security, API behaviour, maintainer procedures and rationale.
- Direction: the split in section 2. No section of the new README longer than a screen.

### 4.4 Architecture as drawn process

**D4 — Nothing is drawn** · High · CONFIRMED · missing

- Reader scenario: a caller sets `NoCheckSoft` to speed things up and wants to know what still runs. A maintainer wants to know why an ELF binary is described before the text checks. Both must read `fileBuffer` in `magic.go` (130 lines of `goto`).
- The README describes the order nowhere, and describes the file-access path in three scattered paragraphs.
- Direction: `docs/architecture.md` with the diagrams of section 5.

### 4.5 Usefulness and audience fit

**D14 — "Untrusted files" lists limits, not duties** · Medium · CONFIRMED · README:141-159

- Reader scenario: an operator scanning uploads wants a recipe. The section does not say that `Buffer` examines everything it is given, so the caller sets the bound; that custom magic files are trusted input; or which flags to set.
- "The context variants put a time limit on top" overstates. The godoc of `FileContext` is accurate: one built-in analysis and one read are not interrupted.
- There is no `SECURITY.md`, in a public parser of hostile input.
- Direction: a limits table (what is bounded, by what, default, how to change), a recommended setup (`WithBytesMax`, a context deadline, `Error`), the wording of the godoc for cancellation, and a reporting address.

**D15 — Custom magic has no how-to** · Medium · CONFIRMED · README:29-39

- Reader scenario: a user wants their own rules in front of the embedded ones. The table row says "the order of the options is the order of precedence"; which order gives which result, how to see warnings and how to read a `LoadError` are only in the examples, which the README does not mention.
- `WithMagicFiles()` with no paths returns no error and uses the embedded database.
- Direction: a how-to in `docs/usage.md` built from `ExampleWithDefaultMagic` and `ExampleLoadError`; decide whether an empty path list should be an error.

### 4.6 Coverage

**D5 — Result vocabulary** · High · CONFIRMED · missing

- Reader scenario: an agent must branch on "type unknown". Nothing says that this is `data`, `application/octet-stream`, `???` or `UNKNUNKN` depending on the flag, or that an empty file gives `inode/x-empty` through `File` and `application/x-empty` through `Buffer`.
- Direction: a table per flag set: shape of a normal result, unknown, empty, one byte, directory and other non-files, compressed, several matches.

**D6 — Error contract** · High · CONFIRMED · missing

- Reader scenario: a caller writes error handling. Nothing lists the errors: option validation, `*LoadError` versus a wrapped OS error for a missing magic file, OS errors under `Error`, `output buffer space exceeded`, the indirect and name limits, context errors.
- Direction: one table: when, error, how to test (`errors.Is`, `errors.As`), whether a result string accompanies it.

**D11 — Maintainer procedures** · Medium · CONFIRMED · README:184-213, test headers

- The `./ref` step cannot be followed as written. The Homebrew line is the only platform covered. `LIBMAGICGO_NO_TIME_BOUNDS`, `ELF_WRITE_FIXTURES`, `FILE_REPO` and `CC` are undocumented, as are the three fuzz targets, the benchmarks, the CI jobs and how to reproduce them locally (a Linux container was used for v0.1.0).
- Direction: `CONTRIBUTING.md`; give the build command for `ref`, or add a `make ref` target.

**D20 — No changelog** · Low · CONFIRMED · missing

- Behaviour changes (flag values, escaping, `Buffer` no longer truncating) are recorded only in merged pull requests.
- Direction: `CHANGELOG.md`, starting with v0.1.0.

**D18 — Package documentation** · Low · CONFIRMED · `magic.go`

- The overview is five lines and names no entry point. "Default limits, as in libmagic." heads a block with one constant; the other three defaults are not exported. The ten `NoCheck*` flags share one comment. `LoadError.Warnings` has none.
- Direction: an overview that names the three entry points, the helpers, limits and where the longer documents are; one line per `NoCheck*` flag.

**D19 — Time zone** · Low · CONFIRMED · README:34

- Date types print in `time.Local` by default, so the same file is described differently on two machines. The tests pin UTC.
- Direction: state the default in the table and in the compatibility document.

### 4.7 Single source of truth

**D13 — The options table** · Medium · CONFIRMED · README:24-45

- It repeats the godoc partially. Missing: `IdentifyBuffer`, `(*Magic).WithFlags`, `Flags()`, `Warnings()`, `DefaultBytesMax`. A caller who trusts it does not learn that flags can be changed without reloading the database.
- Direction: the godoc is the reference. The README keeps only the quickstart and links to the reference and to the examples.

**D12 — The earlier audit** · Medium · CONFIRMED · `docs/audits/codebase-audit-2026-12-10.md`, `cdf_bounds_test.go`, `compress_cases_test.go`, `elf_budget_test.go`, git history

- Thirteen test comments and several commit messages cite findings "C1" to "C34" of "the 2026-12-10 audit". The document is untracked, so for anyone else the references lead nowhere.
- The document itself describes commit `b9b46d2`. All 39 findings were addressed in v0.1.0, and it carries no status. A reader takes its line numbers and defects for current.
- Direction: either commit it with a status header and a table of finding → pull request, or replace the citations in the tests with a description of the case. See open question 1.

**D16 — Terminology** · Medium · CONFIRMED · README, godoc

- "upstream" 28 times in the README and never in the godoc; "libmagic" 24 and 17; "file(1)" and "the reference" as well. Sometimes they mean the project, sometimes the C library, sometimes the `file` program, and the difference matters (the library and the program do not behave alike, for example on locale).
- "bytes limit" (godoc), "output limit" (README) and `WithBytesMax` name one setting.
- "magic database", "magic files", "magic source", "definitions" name overlapping things.
- Direction: a short glossary; "libmagic" for the C library, "`file`" for the program, "upstream" only for the project and its repository; "read limit" for `WithBytesMax`; "database" for what is loaded and "magic file" for one source file.

**D22 — Licence statements** · Low · PLAUSIBLE · `NOTICE`, `inflate.go`, `lzmadec.go`

- NOTICE says the two decoders are new code. Their headers carry the upstream copyright line and "Go port".
- Direction: maintainer decision (open question 4), then make both say the same.

### 4.8 Findability

**D17 — No routes** · Low · CONFIRMED · README

- One external link, no internal link, no table of contents. The examples, the package reference, the release notes and the CI configuration are not linked.
- Direction: a "Documentation" list in the README once the split exists; each split document links back.

---

## 5. Diagram backlog

In order of value. All five were drafted from the code at `d6dccc3` and all five are now in the docs. The blocks below are the corrected versions, identical to the ones in `docs/architecture.md` and `CONTRIBUTING.md` (see "Checks made after the changes").

### 5.1 The lookup pipeline — `docs/architecture.md`, first section; link from README

Source: `fileBuffer` in `magic.go`.

```mermaid
flowchart TD
    A[bytes to examine] --> B{length}
    B -- 0 --> E1["result: empty"]
    B -- 1 --> E2["result: very short file (no magic)"]
    B -- 2 or more --> C["detect encoding<br/>off: NoCheckEncoding"]
    C --> Z{"compressed?<br/>needs Compress<br/>off: NoCheckCompress"}
    Z -- yes --> ZR["describe contents<br/>(nested lookup), stop"]
    Z -- no --> T["tar<br/>off: NoCheckTar"]
    T --> J["JSON<br/>off: NoCheckJSON"]
    J --> V["CSV<br/>off: NoCheckCSV"]
    V --> S["SIMH tape<br/>off: NoCheckSIMH"]
    S --> D["CDF / OLE2<br/>off: NoCheckCDF"]
    D --> L["ELF analysis, File only<br/>off: NoCheckELF"]
    L --> M["magic database, binary rules<br/>off: NoCheckSoft"]
    M --> X["text: database text rules,<br/>then line and encoding description<br/>off: NoCheckText"]
    X --> F["nothing matched: data"]
    M -. "a match in any check above ends the lookup" .-> R[result]
    X -. match .-> R
    F --> R
    R --> O["append MIME encoding if asked;<br/>escape unless Raw"]
```

Caption (now the notes under the diagram in `docs/architecture.md`): a match ends the lookup unless `Continue` is set; the ELF text is appended to the database's description of the binary; cancellation is checked between the boxes and inside the database match.

### 5.2 How `File` reaches the bytes — `docs/architecture.md`; link from `docs/usage.md`

Source: `FileContext` in `magic.go`, `fsmagic.go`.

```mermaid
flowchart TD
    A["File(name)"] --> B{"lstat<br/>(stat with Symlink)"}
    B -- "directory, socket" --> D2["described, no read"]
    B -- symbolic link --> D3["symbolic link to target /<br/>broken symbolic link to target"]
    B -- FIFO --> D4["fifo (named pipe)"]
    B -- "device, no Devices flag" --> D5["character / block special (maj/min)"]
    B -- "empty regular file" --> D6[empty]
    B -- fails --> B1{"Error flag?"}
    B1 -- no --> D1["result: cannot open 'name' (reason)"]
    B1 -- yes --> ERR[Go error]
    B -- "regular file, or device with Devices" --> C["open, non-blocking on unix"]
    C -- fails --> C1{"Error flag?"}
    C1 -- no --> D7["regular file, no read permission /<br/>cannot open"]
    C1 -- yes --> ERR
    C --> E{type of the opened file}
    E -- regular --> F["read up to the read limit"]
    E -- "FIFO, see below" --> G["read while reads return PIPE_BUF,<br/>600 ms allowance"]
    E -- device --> H["one read, 600 ms allowance"]
    F & G & H -- read error --> ERR
    F & G & H --> P["the lookup"]
```

### 5.3 Loading the database — `docs/architecture.md`; link from the custom-magic how-to

Source: `New`, `loadDefault`, `loadSource` in `magic.go`; `loadFile` in `parse.go`.

```mermaid
flowchart TD
    N["New(options...)"] --> V{"options valid?"}
    V -- no --> E0["error: magic: ... must be positive"]
    V -- yes --> S{"any magic source given?"}
    S -- no --> EMB
    S -- yes --> L["for each source, in option order"]
    L --> K{kind}
    K -- WithDefaultMagic --> EMB["embedded database<br/>parsed once per process, about 20 ms"]
    K -- "WithMagicFiles / WithMagicFS" --> P1["file, or every regular file<br/>of a directory, sorted by name"]
    K -- WithMagicData --> P2[bytes in memory]
    P1 -- "path missing or unreadable" --> E1["error wrapping the OS error"]
    P1 & P2 --> PA["parse magic(5) text"]
    PA -- "invalid line, read error, or compiled .mgc" --> E3["LoadError listing each ParseError"]
    PA --> DB["one database per source,<br/>entries ordered by strength"]
    EMB --> DBS
    DB --> DBS["databases consulted in option order;<br/>named entries: first definition wins"]
    DBS --> M["Magic: immutable, shareable"]
```

### 5.4 Keeping the database and the reference in step — `CONTRIBUTING.md`

Source: `scripts/update-magic.sh`, `scripts/golden/generate.sh`, `.github/workflows/ci.yml`.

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

### 5.5 Source map — `docs/architecture.md`

```mermaid
flowchart TD
    API["magic.go<br/>options, New, File / Buffer / Reader, the lookup"]
    API --> FS["fsmagic.go, open_*.go, devnum_*.go<br/>file system objects"]
    API --> SOFT["match.go<br/>database matching"]
    API --> LOAD["parse.go, strength.go, types.go<br/>magic(5) parser and ordering"]
    API --> ENC["encoding.go, ascmagic.go<br/>text and encodings"]
    API --> Z["compress.go<br/>inflate.go, lzmadec.go, klauspost zstd"]
    API --> FMT["tar.go, json.go, csv.go, simh.go"]
    API --> CDF["cdf.go, readcdf.go"]
    API --> ELF["elf.go"]
    SOFT --> RX["regex.go, der.go"]
    SOFT --> PR["print.go, cutil.go<br/>C printf and ctype emulation"]
    LOAD --> RX
```

Further candidates, not drafted: a sequence diagram of a `Compress` lookup (outer format, decoder, nested lookup, how the two descriptions are joined); a table rather than a diagram for the limits.

---

## 6. Missing-docs backlog

In order of what it unblocks.

1. **Result reference** (D5): table of result shapes per flag set, with the unknown, empty and non-file cases. Unblocks every caller that branches on a result.
2. **Error reference** (D6, D7): table of errors per entry point with the `errors.Is` / `errors.As` test. Unblocks correct error handling.
3. **`docs/compatibility.md`** (D1): the single list of differences from libmagic. Unblocks adoption decisions.
4. **README rewrite** (D3, D10, D17): install, requirements, platforms, quickstart, five facts, links.
5. **`docs/architecture.md`** with diagrams 5.1, 5.2, 5.3, 5.5 (D4).
6. **`CONTRIBUTING.md`** with diagram 5.4, the test inventory, the `ref` build step, the switches, fuzzing and benchmarks, how to run the Linux and 32-bit checks locally (D9, D11).
7. **Untrusted-input guide and `SECURITY.md`** (D14): limits table, recommended setup, reporting.
8. **Custom-magic how-to** (D15), from the two existing examples.
9. **Glossary** (D16), ten terms.
10. **`CHANGELOG.md`** (D20).
11. **Audit index with status** (D12).
12. Small corrections: D2, D8, D18, D19, D21.

---

## 7. Open questions for the maintainer

1. **The audits.** Should `docs/audits/` be committed? If yes, the code audit needs a status header and a finding → pull request table. If no, thirteen test comments that cite its finding IDs need rewording. *Answered: committed, with the status header and the index.*
2. **Promise in the first paragraph.** "Byte-for-byte the same output" or "the same output except for the documented differences"? The second is what the code does.
3. **`WithMagicFiles()` with no paths.** Intended to fall back to the embedded database, or an error like `WithMagicFiles("")`? *Answered by the change: it is an error.*
4. **Licence of `inflate.go` and `lzmadec.go`.** New code under the project's BSD 2-Clause licence, as NOTICE suggests, or under the upstream licence, as their headers say? *The wording now agrees (both: under the upstream terms); the choice itself is open.*
5. **Where the long documents live.** `docs/` in the repository, or should pkg.go.dev be the main surface, with more in the package overview? This decides how much goes into godoc (D13, D18).
6. **Security contact.** Is there an address or a process for `SECURITY.md`? *Answered: no `SECURITY.md`.*
7. **`.Z` reference.** Is BSD `uncompress` an acceptable reference, or should the comparison be redone with GNU gzip before the README names it (D23)? *No longer blocks anything: the README does not name a reference program any more.*
8. **Stability statement.** The release notes say the API may change on 0.x. Should the README say which parts are considered settled?
