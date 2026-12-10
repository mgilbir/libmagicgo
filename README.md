# libmagicgo

A pure Go (no cgo) implementation of [libmagic](https://github.com/file/file),
the file type identification library behind the `file(1)` command.

It reads the upstream `magic(5)` database, which is embedded in the package. It
aims to produce byte-for-byte the same output as libmagic for the same database
version. Conformance is checked against the upstream test suite.

```go
import magic "github.com/mgilbir/libmagicgo"

desc, err := magic.IdentifyFile("photo.jpg")   // "JPEG image data, JFIF standard 1.01, ..."
mime, err := magic.MIMEType(data)              // "image/png"
mime, err = magic.MIMETypeFile("photo.jpg")    // "image/jpeg"

m, err := magic.New(magic.WithFlags(magic.Mime))
s, err := m.File("notes.txt")                  // "text/plain; charset=us-ascii"
```

A `*magic.Magic` is immutable once created and safe for concurrent use. The
embedded database is parsed once on first use, which takes about 20 ms.

### Options

| Option | Purpose |
| --- | --- |
| `WithFlags(f)` | `Continue` (`-k`), `MimeType`, `MimeEncoding`, `Mime`, `Extension`, `Apple`, `Raw`, `Symlink`, `Devices`, `Error`, `Compress` (`-z`), `CompressTransp` (`-Z`), `NoCheck*`. The values are libmagic's `MAGIC_*` values. |
| `WithMagicFiles(paths...)` | use magic source files or directories instead of the embedded database |
| `WithMagicFS(fsys, root)` / `WithMagicData(name, data)` | load magic from an `fs.FS` or from memory |
| `WithDefaultMagic()` | use the embedded database together with your own magic; the order of the options is the order of precedence |
| `WithBytesMax(n)` | how much of a file `File` and `Reader` read (default 7 MiB, like libmagic) |
| `WithIndirectMax(n)`, `WithNameMax(n)`, `WithRegexMax(n)` | libmagic's `indir`, `name` and `regex` parameters |
| `WithLocation(loc)` | time zone for local-time date types |

Magic is loaded from source files in the magic(5) text format. Compiled
databases (`magic.mgc`) are not supported and are rejected with an error
that says so. A magic file with an invalid line fails to load, as in
libmagic; the returned `*LoadError` lists each line with the reason.

`FileContext`, `BufferContext` and `ReaderContext` take a
`context.Context`. Cancellation is checked between the steps of a lookup
and while the database is matched.

The package is named `magic`; its import path ends in `libmagicgo`.

## Magic database

The `magic/Magdir` definitions and the conformance tests in `testdata/upstream`
are copied verbatim from the upstream repository by a script. The ref and
commit they came from are recorded in `magic/VERSION`.

```
make update-magic                    # newest FILE5_* release tag
make update-magic FILE_REF=FILE5_46  # a specific tag
make update-magic FILE_REF=master    # any branch or commit
```

The script copies exactly the fragments listed in upstream's
`magic/Makefile.am`, which is what upstream compiles into `magic.mgc`.

## Status

The upstream tests (`go test -run TestUpstreamConformance`) are the main gate.
Implemented:

- the complete magic(5) language: all numeric, date, float, string, pstring,
  16-bit string, search, regex, indirect, name/use, default/clear, der, guid,
  octal, msdos date/time and offset types; masks and operators; relative and
  indirect offsets; conditionals; `!:mime`, `!:ext`, `!:apple`, `!:strength`
- strength-based ordering that reproduces libmagic's tie-breaking exactly
- text and encoding detection (ASCII, UTF-8/16/32, Latin-1, extended ASCII,
  EBCDIC, line terminators), JSON, CSV, tar, SIMH, CDF/OLE2 and ELF analysis
- file system objects (directories, symlinks, devices, FIFOs, sockets)
- looking inside compressed files (`Compress`, like `file -z`): gzip, zlib,
  bzip2, xz, lzma, lzip, zstd, LZ4, compress (`.Z`) and the first entry of
  zip files

Not implemented: the OS/2 apptype check (upstream only uses it on OS/2).

### Compressed files

Upstream decompresses some formats with libraries it was built with and
hands the rest to external programs (`gzip`, `uncompress`, `lz4`, `lrzip`).
This package never runs external programs. It decodes everything
in-process and reproduces what upstream reports, including its error
messages. The reference is upstream built with zlib, bzlib, liblzma,
libzstd and lzlib, with GNU `gzip` and `lz4` installed.

- gzip, zlib, xz, lzma and lzip match upstream, including on truncated and
  corrupt data. The deflate and LZMA/LZMA2 decoders are written for this
  purpose so that partial output and error messages match zlib, liblzma
  and lzlib exactly.
- bzip2 uses `compress/bzip2`. Like upstream, only the first stream is
  decoded. Valid and truncated data match. Some corrupt data differs:
  libbzip2 accepts some invalid Huffman tables that Go rejects, and Go
  accepts some damaged blocks that libbzip2 rejects.
- zstd uses `github.com/klauspost/compress/zstd`. Like upstream, only the
  first frame is decoded. Valid data matches. For corrupt or truncated
  data, how much is recovered and which zstd error code is reported can
  differ from libzstd.
- Decoding stops after the configured output limit, and time and memory
  stay proportional to the input and that limit, whatever sizes the
  headers claim. For zstd the window allocation is capped at the output
  limit plus 256 KiB.
- For the formats upstream sends to external programs, error text depends
  on the program version and its output buffering, so it is approximate.
  Like upstream, compress(1) data is reported twice (once for `gzip`, once
  for `uncompress`).
- Not looked into: SCO LZH, pack and lrzip. They are reported as if
  `Compress` were off.
- xz files with filters other than LZMA2 (e.g. BCJ) are reported as an
  options error, where liblzma would decode them.

### Implementation notes

- Regular expressions are POSIX EREs in the C locale. They are translated
  to Go `regexp` syntax with leftmost-longest matching, matched one byte per
  character, and follow `REG_NEWLINE` semantics. Back-references are not
  supported; the upstream database doesn't use them.
- printf-style descriptions are rendered by a small C `printf` emulation, so
  `%c`, `%#x`, `%lld`, `%g` and widths/precisions behave like C.
- Output always uses the C locale, which is what libmagic gives a program
  that has not called `setlocale`, and what `file` prints under `LC_ALL=C`.
  Every byte that is not printable ASCII is escaped as octal (`\303\251`),
  so a result is always printable ASCII whatever the file or its name
  contains. Use `Raw` to get the bytes as they are, UTF-8 included.
- One piece of a description is limited to 1,024 bytes and the whole
  description to 1 MiB, as in libmagic. Going over a limit is an error
  (`output buffer space exceeded`), not a shortened result. A very long
  interpreter path in an ELF file, or a very long file name, is enough, so
  an error for one file says nothing about the files after it.
- With `Extension`, libmagic prints `(null)` for some fat Mach-O binaries
  (it passes a null pointer to `printf`). Those results have nothing in
  that place here.
- CDF (OLE2) analysis only uses the bytes read into the buffer
  (`WithBytesMax`, 7 MiB by default). Upstream can go back to the file
  descriptor for data beyond that point, so very large OLE2 files may be
  described less fully.

### Untrusted files

The work done for one file is bounded by the size of what is read from
it, not by numbers found inside it:

- `File` and `Reader` read at most `WithBytesMax` bytes.
- CDF (OLE2) analysis allocates at most 24 times the bytes it is given
  plus 64 KiB.
- ELF analysis reads at most 8 MiB from the file in at most 131,072
  reads, and allocates a fixed few KiB. A real binary needs a few
  hundred reads; a file built to need more is described up to the point
  where the allowance ran out, followed by `can't read elf section at N`.
  libmagic has no such allowance and keeps reading.
- With `Compress`, decoding stops at `WithBytesMax` bytes of output, and
  time and memory stay proportional to the input and that limit whatever
  sizes the headers claim.
- The description is at most 1 MiB.

The context variants (`FileContext`, ...) put a time limit on top.

### File, Buffer and Reader

The three entry points follow `magic_file` and `magic_buffer`, including
where those two differ:

- `File` reads at most `WithBytesMax` bytes. `Buffer` examines everything
  it is given. `Reader` reads at most `WithBytesMax` bytes.
- ELF analysis (interpreter, build ID, "stripped", ...) reads the file and
  is only done by `File`. `Buffer` and `Reader` describe an ELF binary from
  the magic database alone, so the description is shorter.
- Offsets relative to the end of the file need the whole file: `File` reads
  the tail of a large file for them, `Reader` cannot.

`Magic.File` also follows libmagic when a file cannot be examined: the
problem is described in the result (``cannot open `x' (No such file or
directory)``, `regular file, no read permission`) and the error is nil.
Set the `Error` flag to get Go errors for these instead. `IdentifyFile`
always returns them as errors.

`File` does not block on FIFOs and devices. They are opened without
blocking, and a FIFO or (with `Devices`) a device gets 600 ms to deliver
data. A symbolic link is described as a link unless `Symlink` is set.

### Comparing with upstream

`TestGolden` compares the package with results recorded from the C libmagic
for every file in `testdata/upstream` and `testdata/regress`, under ten flag
sets, through both `File` and `Buffer`. The recorded results live in
`testdata/golden/results.tsv`, so the test needs no C toolchain. To record
them again (after `make update-magic`, or after adding a file to
`testdata/regress`) you need a C compiler and a libmagic of the version in
`magic/VERSION`:

```
LIBMAGIC_PREFIX="$(brew --prefix libmagic)" make golden
```

The same test checks any files of your own against results recorded for
them by `scripts/golden/ref.c` (built as in `scripts/golden/generate.sh`):

```
LC_ALL=C TZ=UTC ./ref "$PWD/magic/Magdir" /some/files/* > /tmp/mine.tsv
LIBMAGICGO_GOLDEN=/tmp/mine.tsv go test -run TestGolden
```

`TestUpstreamDiff` runs an upstream `file` binary and this package on a list
of files and reports every difference. It is skipped unless configured:

```
LIBMAGICGO_UPSTREAM="/path/to/file -m /path/to/magic.mgc" \
LIBMAGICGO_DIFF_FILES=files.txt LIBMAGICGO_DIFF_FLAGS="-z" \
go test -run TestUpstreamDiff -v
```

### Why not purego / cgo?

Binding the C library with cgo or `purego` would need a matching `libmagic`
shared library and compiled `magic.mgc` on every target machine. With
purego that means a `dlopen` at runtime and C ABI details per platform. A
native implementation is a single static binary that cross-compiles anywhere
and carries its own database. So this project reimplements the engine and
reuses only the data.

## Dependencies

The only third-party module is `github.com/klauspost/compress` (BSD
3-Clause; its xxhash part is MIT), used for zstd. It needs Go 1.25.

## License

The Go code in this repository is under the BSD 2-Clause license (`LICENSE`).

The magic database (`magic/`) and test corpus (`testdata/upstream/`) come
from the file(1) project, Copyright (c) Ian F. Darwin and Christos Zoulas
and contributors. They are distributed under the license in `magic/COPYING`.
Several Go files are ports of upstream C sources. Each one says so in its
header and carries the same upstream license. See `NOTICE`.
