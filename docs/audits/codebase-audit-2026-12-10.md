# libmagicgo codebase audit — 2026-12-10

> **Status: closed.** This audit describes commit `b9b46d2`. All 39 findings
> were addressed in v0.1.0 (pull requests #2–#10); C22 was kept as documented
> behaviour, C34 and C35 were documented and pinned by tests. File names,
> line numbers and defects below are those of `b9b46d2`, not of the current
> code. See [README.md](README.md) in this directory.

Scope: every tracked Go file (14.7k lines), README, Makefile, `scripts/update-magic.sh`, NOTICE, test layout. Commit `b9b46d2`, magic database `FILE5_48`.

Method, in short:

- All Go sources read in full (core matcher/parser/printf/regex/encoding by the lead reviewer; compression, CDF and small format checks, ELF and fsmagic by three independent reviewers).
- A reference harness was built against Homebrew **libmagic 5.48** (same version as `magic/VERSION`) and used for differential testing:
  - upstream test corpus (88 files) x 10 flag sets, `File` and `Buffer` modes, UTC plus three other time zones: **0 differences**;
  - 12,000 local files x 10 flag sets: 1,283 differences. Only the first 60 were logged; they fall in two classes (C3 and C35).
- Mutation testing: 485k mutated inputs through `Buffer` under 10 flag sets (no panics, no errors, worst call 281 ms on a loaded machine); 37k mutated ELF files through `File`; native fuzzing of CDF (8.5M execs), ELF (3.0M) and the decompressors (3.1M). No panic was found on 64-bit.
- `go vet` is clean for linux/386, linux/arm, windows, js/wasm, wasip1, plan9, freebsd and others; `-race` over the corpus with 8 goroutines is clean.

"CONFIRMED" means reproduced by running code or traced line by line. "PLAUSIBLE" means reasoned but not run. "Faithful" means upstream 5.48 does the same thing.

Not verified: behaviour on Windows and Linux at runtime (only cross-compiled, except two 32-bit findings run on linux/386); upstream's behaviour for C15 (traced from `compress.c`, not run).

---

## 1. Summary table

| ID | Sev | Area | Issue | Location | Status |
|---|---|---|---|---|---|
| C1 | High | ELF / DoS | `SHT_SUNW_cap` loop is unbounded: a ~34 MB sparse ELF costs hours of CPU and one `pread` per 16 bytes | `elf.go:1191-1248` | CONFIRMED |
| C2 | High | CDF / DoS | 2.5 KB input forces three 64 MB zeroed allocations | `cdf.go:447-463` | CONFIRMED |
| C3 | High | Matching | Text/binary test type is computed from continuation lines too; text files lose their text suffix and `Continue` prints duplicates | `strength.go:210-214` | CONFIRMED |
| C4 | High (32-bit) | Compress | LZ4 skippable frame size wraps negative: infinite loop or panic | `compress.go:969-973` | CONFIRMED (linux/386) |
| C5 | High (32-bit) | Compress | Stored zip entry with size 0x80000000 panics with slice bounds | `compress.go:867-883` | CONFIRMED (linux/386) |
| C6 | Medium | ELF / DoS | Each `SHT_NOTE` section allocates and reads up to 128 MiB; 256 sections gave 32.5 GiB of allocation in one call | `elf.go:1175-1190`, `1317-1355` | CONFIRMED |
| C7 | Medium | fsmagic | `File` blocks forever on a FIFO when `Extension` or `Apple` is set | `fsmagic.go:129-131`, `magic.go:378` | CONFIRMED |
| C8 | Medium | Compress / DoS | LZMA2 chunks that reset state cost ~15k writes per 12 input bytes: 6.2 s for a 7 MiB xz | `lzmadec.go:217-243`, `556-578` | CONFIRMED |
| C9 | Medium | Compress / DoS | 10-byte zstd input allocates 128 MB (window cap `1<<27`) | `compress.go:542-545` | CONFIRMED |
| C10 | Medium | CDF / DoS | 513-byte input allocates 16 MB for the SAT | `cdf.go:313-321` | CONFIRMED |
| C11 | Medium | API / perf | `File` allocates `bytesMax` (7 MiB) on every call; `WithBytesMax(math.MaxInt)` makes `File` panic | `magic.go:406` | CONFIRMED |
| C12 | Medium | Output / docs | Valid UTF-8 is passed through unescaped; README says output is C-locale and octal-escaped | `ascmagic.go:240-273`, `README.md:100-102` | CONFIRMED |
| C13 | Medium | API | `Buffer` silently truncates to `bytesMax`; `magic_buffer` does not. With `Compress`, truncated lz4/zip input becomes an error | `magic.go:352-355`, `compress.go:107-110` | CONFIRMED |
| C14 | Medium | API affordance | `File`/`IdentifyFile` return `("cannot open ...", nil)` for a missing file | `fsmagic.go:26-31`, `magic.go:395-399` | CONFIRMED (faithful) |
| C15 | Medium | Compress | bzip2 followed by trailing bytes is reported as a decompression error | `compress.go:269` | CONFIRMED (Go side) |
| C16 | Medium | fsmagic | Valid relative symlink reached through a symlinked directory is reported as broken | `fsmagic.go:104-113` | CONFIRMED |
| C17 | Medium | API affordance | Custom magic replaces the embedded database, with no way to add to it; a `.mgc` path gives 1,076 "invalid magic line" errors | `magic.go:211-227` | CONFIRMED |
| C18 | Low | API | `WithMagicFiles("dir/")`, `".."` and `"/"` fail | `magic.go:136` | CONFIRMED (trailing slash); others traced |
| C19 | Low | API | `WithLocation(nil)` is accepted and panics later on local-date rules | `magic.go:171-176`, `print.go:312` | CONFIRMED |
| C20 | Low | Loader | Read error in the middle of a magic file is swallowed; a truncated database loads without error | `parse.go:75-106` | CONFIRMED |
| C21 | Low | Loader / DX | `LoadError` has no `Unwrap` and its message hides the reason | `magic.go:332-349`, `parse.go:666-667` | CONFIRMED |
| C22 | Low | API | `CompressTransp` alone decompresses; in libmagic it is a no-op without `MAGIC_COMPRESS` | `compress.go:99-102`, `magic.go:64-66` | CONFIRMED |
| C23 | Low | Docs | README says ELF analysis uses the buffer for `Buffer`/`Reader`; it never runs there | `README.md:106-107`, `magic.go:542` | CONFIRMED |
| C24 | Low | Compress | xz block size fields are not enforced during decoding; corrupt data reported as OK | `compress.go:337-347` | CONFIRMED vs `xz` |
| C25 | Low | Compress | LZMA2 chunk with packed size < 5 treated as truncation, not corruption | `lzmadec.go:581-587` | CONFIRMED vs `xz` |
| C26 | Low | Compress | LZ4 linked-block match can copy from a previous frame | `compress.go:1059-1064` | CONFIRMED vs `lz4` |
| C27 | Low | Compress | `decodeLZMA1` can return more than `limit` (by up to 272 bytes) | `lzmadec.go:469-471`, `495-497` | CONFIRMED |
| C28 | Low | CDF | 16 MiB limit that upstream does not have, described as upstream's | `cdf.go:400`, `514` | CONFIRMED |
| C29 | Low | tar | GPKG name check off by one | `tar.go:88` | CONFIRMED |
| C30 | Low | DER | Length guard `n > 1<<40` not in upstream | `der.go:73` | CONFIRMED |
| C31 | Low | CDF | FILETIME past year 9999 prints "Thu Jan  1 00:00:00 1970" | `cdf.go:993-996` | CONFIRMED |
| C32 | Low | fsmagic | FIFO with `Devices` returns `("", nil)`; upstream returns NULL | `fsmagic.go:90-93` | CONFIRMED |
| C33 | Low | fsmagic | Empty symlink target with nil error would panic in `errText(nil)` | `fsmagic.go:97-101` | PLAUSIBLE |
| C34 | Low | Robustness | A file can turn the result into the error "output buffer space exceeded" | `match.go:106-110` | CONFIRMED (faithful) |
| C35 | Low | Output | `Extension` on fat Mach-O: upstream prints `16/18/(null)`, Go prints `16/18/` | n/a | CONFIRMED (upstream UB) |
| C36 | Low | Hygiene | Dead and misleading code | several, see 3.7 | CONFIRMED |
| C37 | Low | Tests / DX | No CI, no `.gitignore`, no 32-bit run, conformance only under default flags, several modules untested | repo | CONFIRMED |
| C38 | Low | API / DX | Flag values differ from libmagic; limits not configurable; no cancellation; package name differs from import path | `magic.go:25-80` | CONFIRMED |
| C39 | Low | Tooling | `update-magic.sh` deletes the database before copying the new one | `scripts/update-magic.sh:48-58` | CONFIRMED (traced) |

Counts: 5 High (2 of them 32-bit only), 12 Medium, 22 Low.

---

## 2. System map

### Architecture

One package, `magic` (module `github.com/mgilbir/libmagicgo`), no sub-packages, no CLI.

| Layer | Files | Role |
|---|---|---|
| Public API | `magic.go` | `New`, options, `Magic.File/Buffer/Reader/WithFlags/Warnings`, `IdentifyFile/IdentifyBuffer/MIMEType`, `LoadError`, `ParseError` |
| Loader | `parse.go`, `types.go`, `strength.go`, `regex.go`, `cutil.go` | magic(5) text parser, strength sort with memcmp-compatible tie-break, POSIX ERE to Go regexp translation |
| Matcher | `match.go`, `print.go`, `der.go` | port of `softmagic.c`: offsets, indirection, `use`/`name`, comparisons, C `printf` emulation |
| Built-in checks | `compress.go`, `inflate.go`, `lzmadec.go`, `tar.go`, `json.go`, `csv.go`, `simh.go`, `cdf.go`, `readcdf.go`, `elf.go` | ports of the non-magic tests |
| Text | `encoding.go`, `ascmagic.go` | encoding detection, text description, output escaping |
| File system | `fsmagic.go`, `devnum_*.go` | non-regular files |
| Data | `magic/Magdir` (358 fragments, embedded), `testdata/upstream` | copied from upstream by `scripts/update-magic.sh` |

### Real execution paths

`Magic.File(name)`:

1. `fsmagic` does `Lstat` (or `Stat` with `Symlink`). Directories, devices, FIFOs, sockets, symlinks and empty regular files are answered here. A stat error becomes the *result string* unless `Error` is set (C14).
2. Otherwise a blocking `os.Open` (C7), `f.Stat`, `make([]byte, bytesMax)` (C11), `io.ReadFull`.
3. `fileBuffer` with `hasFile=true`.

`Magic.Buffer(data)` truncates to `bytesMax` (C13), then `fileBuffer` with `hasFile=false`. `Reader` reads up to `bytesMax` and calls `Buffer`.

`fileBuffer` (`magic.go:473-591`), in order:

1. 0 bytes gives "empty", 1 byte gives "very short file (no magic)".
2. `detectEncoding` on the first 64 KiB.
3. `zmagic` if `Compress` or `CompressTransp` is set. It decodes in-process, re-enters `fileBuffer` once on the output with the compress flags cleared, and returns.
4. `isTar`, `isJSON`, `isCSV`, `isSIMH`, `tryCDF`. The first match ends the run unless `Continue` is set.
5. `tryELF`, only when `hasFile` (never for `Buffer`/`Reader`, C23). Its output is kept aside and appended only if soft magic matched.
6. `softmagic` in binary mode: every database, entries sorted by strength.
7. `ascmagic`: re-detects the encoding, runs `softmagic` in text mode on the UTF-8 transcoding, then prints encoding and line-terminator facts.
8. Fallback "data" / `application/octet-stream`, then the charset when `MimeEncoding` is set.

### Key invariants

- `*Magic` is immutable after `New`. All per-lookup state is in `matchState`. Compiled regexps are built at load time. This holds: the race run was clean.
- Output goes through `ms.printf`, which takes a plain string (not a format), rejects any single piece over 1,024 bytes and a total over 1 MiB, and turns that into an error (C34). There is no format-string injection path.
- Recursion is bounded: `use` depth 150, `indirect` count 50, compression nesting 1, JSON depth 500, regex input 8,192 bytes.
- Every slice index derived from file contents in the matcher, CDF and ELF code is preceded by a bounds check (64-bit). The two exceptions found are 32-bit integer conversions (C4, C5).
- What is **not** bounded: time and memory in ELF section handling (C1, C6), CDF table allocation (C2, C10), LZMA2 resets (C8), zstd window (C9). There is no cancellation or deadline anywhere.
- Loading is all-or-nothing per source: any invalid line fails `New` with `*LoadError`. This matches libmagic 5.48, which also rejects such files.

### Sound, said once

The matcher, parser, strength ordering, printf emulation, date handling, encoding detection and the built-in JSON/CSV/SIMH/tar/CDF/ELF ports reproduce libmagic 5.48 to a degree that survived every differential test except C3. That includes upstream quirks that looked like bugs and were discarded after checking against 5.48: negative offsets not matching via `Buffer` when they are the first entry, `bevarint` failing at match time, strict format checking of descriptions, the doubled gzip description, and long file names producing an error.

---

## 3. Findings by category

### 3.1 Correctness

**C3 — Text/binary classification uses continuation lines** · High · CONFIRMED · `strength.go:210-214`

```go
for _, me := range entries {
    for _, m := range me.mp {
        setTestType(me.mp[0], m)
    }
}
```

- Expected: upstream's `set_text_binary` only passes the top-level line of each entry to `set_test_type` (its `while (++i < nme && me[i].mp->cont_level != 0)` loop never iterates, because entries are top-level).
- Found: a numeric continuation such as `>&0 byte x` marks the whole entry as a binary test. The entry `0 search/1024 %PDF-` ends up with both `flagBinTest` and `flagTextTest` (flag `0x60`); upstream has text only.
- Scenario 1: a Python file containing `x = "%PDF-1.4"`. libmagic: `PDF document, version 1.4, ASCII text`. Go: `PDF document, version 1.4`.
- Scenario 2: any real PDF with `Continue`. libmagic: `PDF document, version 1.7\n- data`. Go: `PDF document, version 1.7\n- PDF document, version 1.7\n- data`. Same duplication with `Continue|Mime` and `Continue|Extension`.
- Verified cause: changing the loop to `setTestType(me.mp[0], me.mp[0])` in a scratch copy makes all cases match 5.48, and the upstream conformance tests still pass.
- Reach: every top-level `search`/`regex` entry with a text-looking pattern and a numeric continuation. In the 12k-file run it produced all non-`Extension` differences that were logged.
- Direction: apply the one-line change and add the two scenarios as tests. Add a `Continue` variant to the conformance run (C37).

**C16 — Valid symlink reported as broken** · Medium · CONFIRMED · `fsmagic.go:104-113`

```go
resolved = filepath.Join(filepath.Dir(name), target)
if _, err := os.Stat(resolved); err != nil { return ms.badLink(err, target) }
```

- `filepath.Join` removes `..` lexically, which is wrong when a directory in `name` is itself a symlink.
- Scenario: `real/sub/lnk -> ../target.txt` and `other/alias -> real/sub`. `File("other/alias/lnk")` returns "broken symbolic link to ../target.txt" although `os.Stat` on that path succeeds.
- PLAUSIBLE extension: on Linux, `/proc/<pid>/fd/N -> pipe:[123]` passes the first `Stat` and fails the second.
- Direction: delete the second stat; `os.Stat(name)` on the line above already answers the question.

**C15 — bzip2 with trailing bytes** · Medium · CONFIRMED on the Go side · `compress.go:269`

- Go's `compress/bzip2` expects another stream after the trailer. A valid bzip2 stream followed by 16 zero bytes gives `ERROR:[bzlib: bunzip error -4] (bzip2 compressed data…)`.
- Upstream makes one `BZ2_bzDecompress` call that stops at end of stream (traced, not run), so it should describe the content.
- This contradicts README line 76 ("bzip2 … match upstream, including on truncated and corrupt data").
- Direction: stop after the first stream and add tests for trailing data and two concatenated streams.

**C24, C25, C26, C27 — decoder fidelity** · Low · CONFIRMED

- C24 `compress.go:337-347`: xz block compressed/uncompressed sizes are only compared after the block ends. Flip bit 7 of the first chunk's packed-size high byte in `xz --block-size=512` output: `xz` says corrupt, Go reports the content type with 512 bytes. 41 of 3,000 single-byte mutations disagreed, all of this kind. Direction: pass the declared sizes into `decodeLZMA2` as bounds.
- C25 `lzmadec.go:581-587`: an LZMA2 chunk whose packed size is under 5 is treated as truncated input even when the bytes are present. `xz` says corrupt; Go says "empty (XZ compressed data…)". Direction: return a data error when `end <= len(in)`.
- C26 `compress.go:1059-1064`: with linked blocks the match floor is 0, so frame 2 can copy from frame 1. `lz4 -cdq` fails; Go outputs "SECRETDATA12SECRETDAhello". Direction: use the frame start as the floor.
- C27 `lzmadec.go:469-471`: with a known size just above the limit, the result is clipped to `size`, not `limit`. The overshoot is at most 272 bytes, but it breaks the invariant `FuzzDecompressors` asserts. Direction: clip to `min(size, limit)`.

**C28 — CDF limit that is not upstream's** · Low · CONFIRMED · `cdf.go:400`, `514`

- `cdfMemoryLimit` does not exist in 5.48. With sector size 2^20, a 1.1 KB SummaryInformation gives "Cannot read section info" where `file` prints the summary. Real files use 512 or 4,096, hence low.
- The comment at `cdf.go:48-50` says the constant is "used by upstream's limits".
- Direction: replace it with buffer-relative bounds (see C2) or document it as a deviation.

**C29 — GPKG off by one** · Low · CONFIRMED · `tar.go:88`

- Upstream needs the NUL at index 8 or later (`sizeof` counts the terminator); Go accepts 7.
- Scenario: ustar archive whose first member is named exactly `/gpkg-1`. Go: `Gentoo GLEP 78 (GPKG) binary package for "gpkg-1"`. Upstream: `POSIX tar archive`.
- Direction: `i >= len(gpkgMatch)+1`.

**C30 — DER length guard** · Low · CONFIRMED · `der.go:73`

- Length bytes `8a ff ff 00 00 00 00 00 00 00 05`: upstream lets the high bytes shift out and decodes 5; Go returns `derBad`.
- Direction: mirror the wrap, or keep and document.

**C31 — FILETIME past year 9999** · Low · CONFIRMED · `cdf.go:993-996`

- Go prints a plausible "Thu Jan  1 00:00:00 1970". Upstream 5.48 prints an uninitialised value, so there is no defined reference.
- Direction: print a "*Bad*"-style marker.

**C35 — `(null)` in extension output** · Low · CONFIRMED

- `Extension` on fat Mach-O binaries: libmagic prints `16/18/(null)(null)` (C `printf("%s", NULL)`); Go prints `16/18/`. This accounted for all 52 logged `Extension` differences; the other 1,222 were not logged and are assumed to be the same class.
- Upstream's output is undefined behaviour. No action unless byte parity on this platform is wanted; worth a line in the README.

### 3.2 Resource exhaustion on untrusted input

**C1 — ELF `SHT_SUNW_cap` loop** · High · CONFIRMED · `elf.go:1191-1248`

```go
for {
    coff += int64(csz)
    if coff > int64(sh.size) { break }
    if e.pread(cbuf[:csz], e.seekPos) != int(csz) { ... }
```

- `sh.size` comes from the file. A zero-filled region is tag `CA_SUNW_NULL` forever. Up to 32,768 section headers can each rescan the same region.
- Measured: 64 sections x 4 MiB inside the buffer, 0.8 s. 64 sections x 32 MiB beyond the buffer (one `pread` syscall per 16 bytes), 3 min 19 s.
- Extrapolated: 32,768 sections, about 7.5 minutes for a ~6 MB file and about 28 hours for a ~34 MB sparse file. The result is a normal "…, stripped".
- Faithful to upstream, but a library that is given untrusted files needs a bound.
- Direction: cap total cap entries per file, read the section with one bounded `pread`, and process at most one such section.

**C2 — CDF short-sector chain allocation** · High · CONFIRMED · `cdf.go:447-463`

```go
scn.len = r.countChain(ssat, sid, h.secSize())
if scn.len != 0 && ss > cdfAllocLimit/scn.len { ... }
if scn.tab = cdfMakeBytes(r, scn.len*ss); ...
```

- The allocation is chain length x short sector size (up to 2^20 from the header), capped only at 64 MB, before any sector is validated.
- Scenario: 2,560-byte input with `shortSecSizeP2=20`, a 64-entry SSAT chain and three directory entries (`FileHeader`, `\x05SummaryInformation`, `\x05DocumentSummaryInformation`). Each lookup allocates 64 MiB and then fails.
- Measured: 192 MB allocated and 20 ms per `Buffer` call, against 11 KB and 24 µs for a benign header. 32 goroutines x 10 calls reached 8.4 GB `HeapSys`. Output is the innocuous "Composite Document File V2 Document, Cannot read section info".
- Upstream does the same `calloc`, but untouched pages cost nothing there. In Go the memory is zeroed.
- Direction: bound the allocation by the real mini-stream size before allocating. As a rule, no CDF allocation should exceed `len(buf)` by more than a constant. This also resolves C10 and C28.

**C10 — CDF SAT allocation** · Medium · CONFIRMED · `cdf.go:313-321`

- A valid header with `numSectorsInMSat=257` plus one byte (513 bytes total) allocates 15 MB. Direction: clamp `sat.len` to `len(buf)/ss`.

**C6 — ELF note sections** · Medium · CONFIRMED · `elf.go:1175-1190`

- `nbuf := make([]byte, sh.size)` with `sh.size` up to 128 MiB, and each section costs only one note count.
- Scenario: 127 MiB sparse file with 256 `SHT_NOTE` headers covering the whole file. One `File` call: 7.0 s, 32.5 GiB total allocation, 709 MiB runtime `Sys`.
- Direction: read notes through a bounded window and cap cumulative note bytes per file.

**C8 — LZMA2 reset storm** · Medium · CONFIRMED · `lzmadec.go:217-243`, `556-578`

- Each chunk with control byte >= 0xC0 rewrites about 15k probabilities; a valid chunk is 12 bytes.
- Scenario: xz header, block header, then the 12-byte chunk repeated to 7 MiB. `Buffer` with `Compress` takes 6.2 s for 611k bytes of output. Other full-size inputs finish in under 0.5 s.
- Direction: reset from a pre-built template with `copy`, or reset lazily.

**C9 — zstd window** · Medium · CONFIRMED · `compress.go:542-545`

- Input `28 b5 2f fd 00 88 09 00 00 41` (10 bytes) allocates 128 MB and the call reports "very short file".
- Output is capped at `bytesMax`, so a window above that buys nothing useful.
- Direction: lower the cap to 8-32 MiB. The README already says zstd errors can differ.

**C4, C5 — 32-bit integer conversions** · High on 386/arm, unreachable on 64-bit · CONFIRMED on linux/386

- C4 `compress.go:969-973`: `n := int(binary.LittleEndian.Uint32(in[4:]))`. An LZ4 skippable frame with size `0xfffffff8` makes `8+n == 0`, so the loop never advances. Size `0xfffffff0` panics with `slice bounds out of range [-8:]`. Reproducer: any valid LZ4 frame followed by `50 2a 4d 18 f8 ff ff ff`, with `Compress`.
- C5 `compress.go:867-883`: `end := pos + int(n)` for a stored zip entry. A 30-byte `PK\x03\x04` header with method 0 and both sizes `0x80000000` panics in `zPKZip`.
- Direction: compare in `uint64` before converting, and add a `GOARCH=386` test job (C37). zip has no test at all today.

**C11 — `File` allocation** · Medium · CONFIRMED · `magic.go:406`

```go
data := make([]byte, m.bytesMax)
```

- Measured: 7.36 MB allocated per `File` call on a 12-byte file (686 µs against 368 µs for `Buffer` on the same bytes).
- `New(WithBytesMax(math.MaxInt))` succeeds, then `File` panics with `makeslice: len out of range`. That is the obvious way to ask for "no limit". `Buffer` works with the same setting.
- Direction: size the buffer as `min(st.Size(), bytesMax)` for regular files and grow for others; reject or clamp absurd limits in `WithBytesMax`.

**C7 — FIFO blocks `File`** · Medium · CONFIRMED · `fsmagic.go:129-131`, `magic.go:378`

- With `Extension` or `Apple`, `fsmagic` declines the FIFO (as upstream does) and `os.Open` then blocks until a writer appears. Upstream opens with `O_NONBLOCK`.
- The same blocking open is reachable by swapping a path for a FIFO between `Lstat` and `Open`; `File` does not re-check the opened descriptor's mode. With `Devices`, a tty is read with a blocking `io.ReadFull`.
- Direction: open with `O_NONBLOCK` on unix, `fstat` the descriptor, and refuse or time-limit non-regular files.

**C34 — Files that turn the result into an error** · Low · CONFIRMED, faithful · `match.go:106-110`

- A `PT_INTERP` string over ~1,000 bytes, a CDF title of 1,020 characters, or a missing path longer than ~1,000 bytes all return `output buffer space exceeded` and no description. libmagic does the same.
- A caller that treats an error as "skip this file" can be steered by the file's author.
- Direction: document it, or degrade to the description without the oversized piece.

### 3.3 Unintended paths and API holes

**C13 — `Buffer` truncates** · Medium · CONFIRMED · `magic.go:352-355`

- Scenario: custom rule `7500000 string WXYZ far-magic` and a 7.6 MB buffer. `magic_buffer` returns `far-magic`; Go returns `data`. (For files, both return `data`.)
- With `Compress`, a 9 MiB LZ4 frame or zip gives a description through `File` and `ERROR:[lz4: Invalid frame ]` / `ERROR:[gzip: Unexpected end of file]` through `Buffer` and `Reader`, because `complete` is true for anything that is not a regular file (`compress.go:107-110`).
- Direction: do not truncate in `Buffer` (the caller already holds the memory), and mark the input incomplete when `Reader` hits its limit. At minimum document both.

**C18 — `WithMagicFiles` path handling** · Low · CONFIRMED for the trailing slash · `magic.go:136`

```go
source{fsys: os.DirFS(path.Dir(toSlash(abs))), root: path.Base(toSlash(abs)), name: p}
```

- `WithMagicFiles("/x/mg/")` fails with ``cannot read magic file `/x/mg/': stat mg: no such file or directory`` because `Dir` and `Base` of `mg/` are both `mg`. Shell completion produces exactly this form.
- Traced, not run: `".."` and `"/"` yield an invalid `fs` path; on Windows `C:\file` yields `os.DirFS("C:")`, which is the current directory on that drive.
- `abs := p` is a leftover name; nothing is made absolute.
- Direction: `filepath.Clean` first, split with `filepath.Dir`/`Base`, and special-case roots.

**C19 — `WithLocation(nil)`** · Low · CONFIRMED · `magic.go:171-176`

- `New` succeeds; a rule with `ldate` then panics with `time: missing Location in call to Time.In`. Direction: reject nil in the option.

**C20 — Read errors swallowed while loading** · Low · CONFIRMED · `parse.go:75-106`

- Scenario: an `fs.FS` whose file returns an error after 24 bytes of a two-rule file. `New` returns no error and no warning; the second rule is silently missing.
- Direction: record any non-EOF error from `ReadString` as a load error.

**C22 — `CompressTransp` alone** · Low · CONFIRMED · `compress.go:99-102`

- gzip of text with `CompressTransp` only: Go returns `ASCII text`; libmagic with `MAGIC_COMPRESS_TRANSP` only returns `gzip compressed data…`.
- The code comment says this is intended ("CompressTransp implies Compress"). It is friendlier than upstream, but it is an undocumented difference in a package that promises parity.
- Direction: keep, and say so in the flag's doc comment and README.

**C32, C33 — fsmagic edges** · Low

- C32 `fsmagic.go:90-93`, CONFIRMED: FIFO with `Devices` returns `("", nil)`. libmagic returns NULL with no message. An empty success string is the worst of both. Direction: return a description or an error.
- C33 `fsmagic.go:97-101`, PLAUSIBLE: if `Readlink` returns `""` with a nil error, `errText(nil)` dereferences nil. Not triggerable on macOS. Direction: synthesise an error for an empty target.

### 3.4 Incoherences

**C12 — Output escaping contradicts the README** · Medium · CONFIRMED · `ascmagic.go:237-273`, `README.md:100-102`

- README: "Output always uses the C locale. Non-printable bytes are escaped as octal, as upstream does under `LC_ALL=C`."
- Code comment: "like file_getbuffer() in a UTF-8 locale: valid UTF-8 is decoded and printable characters are kept".
- Scenario with the embedded database: an Applesauce A2R image. libmagic in the C locale: `Applesauce A2R 1.x Disk Image, 5.25\342\200\263 SS 40trk, `. Go: `Applesauce A2R 1.x Disk Image, 5.25″ SS 40trk, `.
- Scenario 2: symlink to `café`. libmagic: `symbolic link to caf\303\251`. Go: `symbolic link to café`.
- `TestUpstreamDiff` runs upstream with `LC_ALL=C`, so it reports these as differences.
- Direction: decide which is the contract. Either escape byte-wise always (matches README and the diff test) or fix the README and run the diff test in a UTF-8 locale. An option to choose would also be reasonable.

**C23 — README on ELF and buffers** · Low · CONFIRMED · `README.md:106-107`, `magic.go:542`

- The README says ELF analysis "uses the buffer only for pipes and `Buffer`/`Reader`". The gate is `b.hasFile`, so `Buffer`/`Reader` never run it (this matches libmagic's `fd != -1`).
- Same bytes: `Buffer` gives `ELF 64-bit LSB executable, x86-64, version 1 (SYSV)`; `File` adds `, dynamically linked, interpreter …, BuildID…, stripped`.
- Consequence: the `b.readAt == nil` branch at `elf.go:1502` and every `elfSizeUnknown` check are dead (C36).
- Direction: fix the README. Consider running `tryELF` in buffer-only mode for `Buffer`/`Reader`; the code supports it and does no I/O in that mode.

**C36 — Dead and misleading code** · Low · CONFIRMED (linter and trace)

- Unused: `readAll` (`parse.go:1379`), `errHad` (`match.go:100`), `type set` (`types.go:306`), `cArg.isU` (`print.go:85`), `(*elfFile).word` (`elf.go:211`), `var _ = utf8.RuneError` with its import (`strength.go:241`), `checkDone`'s `rv` parameter (`magic.go:593`).
- Unreachable: `elfSizeUnknown` and its checks (`elf.go:30`); the Thumbs.db catalog path (`readcdf.go:198-217`, `256-261`, `cdf.go:809-898`), which is also dead upstream and has 0% coverage.
- Tautology: `match.go:707`, the clause after `||` can never add anything.
- Write-only: `cdfStream.dirlen`, `cdfErrENOMEM`, several catalog and summary fields; unused `h *cdfHeader` parameters.
- Stale comments: `compress.go:294-296` mentions an xz package that is not a dependency; `cdf.go:436-438` describes an upstream branch that is dead in 5.48; `cdf.go:31-33` says inputs stay "far below" the allocation limit (C2 lands exactly on it); `readcdf.go:69` names `cdfAsciiLower`.
- Names: `zMethod.name` is "gzip" for the compress, frozen, LZH, pack and zip rows (it is upstream's program name, used in error text); `lzipMargin` is a mutable package variable used as a constant (`compress.go:576`).
- Ineffectual assignments: `ascmagic.go:99`, `magic.go:573`, `match.go:924`, `lzmadec.go:315`.

### 3.5 Affordance mismatches

**C14 — Missing files are a "successful" result** · Medium · CONFIRMED, faithful · `fsmagic.go:26-31`, `magic.go:395-399`

- `magic.IdentifyFile("/nonexistent/photo.jpg")` returns ``("cannot open `/nonexistent/photo.jpg' (No such file or directory)", nil)``. The same string comes back under `MimeType`, where a caller expects a MIME type.
- The README's first example is `desc, err := magic.IdentifyFile("photo.jpg")`, which invites `if err != nil`. A caller that stores the result has just stored an error message as a file type.
- libmagic does the same unless `MAGIC_ERROR` is set, so this is parity. For a Go API the safe default is the reverse.
- Direction: make `Error` behaviour the default for the package-level helpers, or state this prominently next to the example.

**C17 — Custom magic replaces the default; `.mgc` is not recognised** · Medium · CONFIRMED · `magic.go:211-227`

- Any `WithMagic*` option drops the embedded database, and `embedded` is unexported, so "the default rules plus mine" cannot be expressed.
- `New(WithMagicFiles(".../magic.mgc"))` returns `magic: 1076 error(s) in magic files; …magic.mgc, 1: invalid magic line; …`. The first warning is ``offset `\x1c…' invalid``. Anyone coming from libmagic will pass that path.
- Direction: add an option that includes the embedded database as a source, and detect the `.mgc` magic number to return one clear error.

**C21 — `LoadError` is hard to use** · Low · CONFIRMED · `magic.go:332-349`

- `errors.As(err, &parseErr)` is false: there is no `Unwrap() []error`.
- The message lists `x, 2: invalid magic line` for every failure. The actual reason (``type `garbage' invalid``) is only in `LoadError.Warnings`, which `Error()` does not print.
- Direction: put the reason in the error itself and implement `Unwrap`.

**C38 — Smaller API gaps** · Low · CONFIRMED

- `Flags` "mirror" `MAGIC_*` but have different numeric values (`Extension` is `0x10`, which is `MAGIC_MIME_TYPE` in C).
- `indirMax`, `nameMax`, `regexMax` and the ELF limits are fields with no option (libmagic has `magic_setparam`).
- No `context.Context`, deadline or work budget anywhere; see design tension 1.
- `MIMEType` takes bytes only; there is no file variant.
- The package is named `magic` while the import path ends in `libmagicgo`.
- `Warnings()` returns the shared slice of the default database.
- `Symlink` is off by default, so `IdentifyFile(link)` describes the link, not the target. This is libmagic's default and is not mentioned in the README.

### 3.6 Documentation

Covered above: C12 (locale), C23 (ELF and buffers), C15 (bzip2 claim), C22 (`CompressTransp`), C28 (comment attributing a limit to upstream).

Checked and correct: the README code example compiles; "about 20 ms" load time (measured 15 ms); 7 MiB default; "CDF analysis only uses the bytes read into the buffer"; the `make update-magic` forms; the list of compression formats; the dependency and licence statements; headers of ported files as described in NOTICE.

Missing: any statement about untrusted input (limits, worst-case time and memory), about `Buffer` versus `File` differences (C13, C23), and about the default handling of missing files and symlinks (C14).

### 3.7 Tests, CI and developer experience

**C37** · Low · CONFIRMED

- No CI configuration and no `.gitignore`.
- The conformance test runs default flags only (plus `Continue` for one case). Running the same corpus under `Mime`, `Extension`, `Apple`, `Continue` and `Raw` against libmagic costs seconds and already passes; C3 would have been caught by adding real PDFs or a `Continue` run on text files.
- No 32-bit test run (C4, C5).
- No tests for fsmagic (symlinks, FIFOs, devices, unreadable files), zip, DER (`derData` 0%, `derCmp` 44%), or the `File`/`Reader` path of the decompressors.
- Fuzz targets exist for CDF, ELF and the decompressors only, and assert output length, not time or allocation. An allocation budget assertion would have caught C2, C6, C9 and C10.
- No `Example` functions, so the README snippet is not compiled by `go test`.
- `TestUpstreamDiff` ignores the upstream command's exit status; a missing binary shows up as a difference on every file.
- Building, testing and vetting from the README and Makefile work as written.

**C39 — `update-magic.sh` is not atomic** · Low · CONFIRMED by reading · `scripts/update-magic.sh:48-58`

- `rm -rf magic/Magdir` runs before the copies. A failure in between (the script uses `set -e`) leaves a partial database in the tree. Direction: build in a temporary directory and move it into place.
- The "latest" lookup only matches `FILE5_*`; a future `FILE6_*` tag would be ignored without notice.

---

## 4. Design tensions

**1. Parity with libmagic versus safety on untrusted input.**
The port copies upstream's limits exactly, and upstream's limits assume lazy `calloc`, a process that can be killed, and a human at a terminal. In a Go server the same limits mean committed zeroed memory and goroutines nobody can cancel (C1, C2, C6, C8, C9, C10). The memory note in the project says the library "must stay self-contained and safe" for untrusted files, so this is the gap that matters most.
Alternative to weigh: a per-lookup budget (bytes allocated, bytes read beyond the buffer, loop iterations) carried in `matchState`, and a `context.Context` variant of `File`/`Buffer`. Exceeding the budget degrades to the soft-magic description. Parity is kept for every file that stays inside the budget.

**2. libmagic's error model in a Go API.**
libmagic reports "cannot open" as the result, returns an empty answer for some cases, and turns oversized output into a hard error. Copied into `(string, error)`, the first breaks the `if err != nil` habit (C14), the second yields `("", nil)` (C32), and the third lets file content choose between result and error (C34).
Alternative: keep a `file(1)`-compatible mode behind a flag, and make the default API return errors for I/O failures and never an empty success.

**3. One result string for every flag combination.**
Description, MIME type, charset, extensions and Apple type are all rendered into one buffer and selected by flags, so `MIMEType` is implemented by re-running with other flags, and callers who want type and description run the whole database twice (about 0.4 ms per pass).
Alternative: have the matcher produce a structured result (description, MIME, charset, extensions) in one pass and render strings from it. The printing code already has the fields at the point of match.

**4. `File` and `Buffer` are different products.**
ELF detail (C23), truncation (C13), compression completeness (C13), negative offsets and end-of-file data all differ between them, partly by upstream inheritance and partly by local choice. The README presents them as interchangeable.
Alternative: define the buffer abstraction around `io.ReaderAt` plus size. `File` passes the file; `Buffer` passes a `bytes.Reader`. The differences then disappear or become explicit options.

**5. Tests prove parity on 88 files under one flag set.**
The upstream corpus is small, and the opt-in diff test needs a binary the README does not help build. The one matcher bug found (C3) was invisible to both and surfaced within minutes of pointing a 5.48 reference at ordinary local files.
Alternative: check in a small reference harness (a build-tagged cgo test helper does not violate the no-cgo rule for the library itself — that is a decision for the owner) or a recorded expected-output corpus generated from libmagic 5.48 across flag sets.

---

## 5. Expectation gaps

| Expected | Found |
|---|---|
| `IdentifyFile` on a missing file returns an error | Returns the text "cannot open …" with a nil error (C14) |
| `Buffer(data)` and `File(path)` agree for the same bytes | ELF detail only via `File`; `Buffer` truncates at 7 MiB; compressed data over the limit errors via `Buffer` (C13, C23) |
| "Output always uses the C locale" | Valid UTF-8 is printed as is (C12) |
| "Byte-for-byte the same output as libmagic" | True on the upstream corpus under 10 flag sets; false for text files hitting `search`/`regex` rules with numeric continuations and for PDFs with `Continue` (C3) |
| I can add my own rules to the built-in ones | Any custom source replaces the built-in database (C17) |
| I can load the system `magic.mgc` | 1,076 parse errors with no hint (C17) |
| `WithBytesMax` with a very large value means "no limit" | `File` allocates that many bytes and panics at `math.MaxInt` (C11) |
| A path with a trailing slash names the same directory | `WithMagicFiles("dir/")` fails (C18) |
| An option that accepts nil validates it | `WithLocation(nil)` panics at match time (C19) |
| A library for untrusted files has bounded time and memory | Bounded output and recursion; unbounded ELF/CDF/LZMA2/zstd work (C1, C2, C6, C8, C9, C10) |
| `errors.As` finds the `*ParseError` inside a load failure | No `Unwrap`; message says only "invalid magic line" (C21) |
| A magic file that fails to read fails to load | Loads the part that was read (C20) |
| `Flags` values match libmagic's `MAGIC_*` numbers | Different numbering (C38) |
| The project builds and tests from the README | Yes. No CI to keep it that way (C37) |

---

## 6. Open questions

1. **What is the output contract for non-ASCII text?** The README says C locale, the code and its comment say UTF-8 locale (C12). Which one is intended decides whether to change code or docs.
2. **Is exact parity or safe behaviour the priority when they conflict?** C1, C2, C6 and C10 are faithful ports of upstream weaknesses. Bounding them means diverging from libmagic on adversarial files.
3. **Are 32-bit targets supported?** If yes, C4 and C5 are High and need a CI job. If no, `go.mod` or the README should say so.
4. **Should `Buffer`/`Reader` run ELF analysis?** The README implies yes, libmagic says no, the code says no (C23).
5. **Is `CompressTransp` working alone intentional as public API?** The code comment says yes; libmagic differs (C22).
6. **Should the default API report missing files as errors?** That breaks parity with `magic_file` but matches Go conventions (C14).
7. **Does upstream describe a bzip2 stream with trailing bytes?** Traced as yes from `compress.c`; not run (C15).
8. **Are the 1,222 unlogged `Extension` differences all the `(null)` class?** The 52 that were logged are. A rerun with full logging would settle it (C35).
9. **Windows:** nothing was executed there. `WithMagicFiles` with drive paths, `errText` wording and `accessible` always returning false are untested.
10. **Should the Thumbs.db catalog code stay?** It is unreachable here and upstream (C36).
