# Compatibility with libmagic

The aim is the output of libmagic 5.48 for the same magic database, byte
for byte. This page is the one list of where that does not hold, on
purpose or not. If you are replacing libmagic or the `file` command, this
is what can change for you.

Words used here: **libmagic** is the C library, **`file`** is the command
line program built on it, **upstream** is the project that maintains both
and the magic database.

## Differences

### Chosen on purpose

| Behaviour | libmagic 5.48 | This package | Why |
| --- | --- | --- | --- |
| Work done on one file | follows counts and sizes found in the file; a crafted ELF or CDF file can cost hours or gigabytes | bounded by what is read; see [untrusted-input.md](untrusted-input.md). A crafted ELF file that exceeds the allowance ends in `can't read elf section at N` | a library must be safe to call on hostile input |
| FIFOs and devices | opening or reading one can block | opened without blocking; when one is read it gets 600 ms to deliver data | a lookup must return |
| `Error` flag | `MAGIC_ERROR` still describes a file that exists but cannot be opened (`no read permission`) | every operating system failure is a Go error | one rule for callers |
| `IdentifyFile`, `MIMETypeFile` | no equivalent | always behave as with `Error` | `if err != nil` should catch a missing file |
| `CompressTransp` alone | `MAGIC_COMPRESS_TRANSP` does nothing without `MAGIC_COMPRESS` | looks inside compressed files | the flag is usable by itself |
| FIFO with `Devices` | returns nothing, with no error | `fifo (named pipe)` | an empty result helps nobody |
| Decompression | partly by running `gzip`, `uncompress`, `lz4`, `lrzip` | in-process only; external programs are never run | no dependence on what is installed |
| Compiled databases (`magic.mgc`) | loaded | rejected with an error that says so | only magic(5) source files are read |
| Locale | the calling program's | always the C locale: everything outside printable ASCII is escaped | a result should depend on the file alone |
| Operating system error text in a result | the system's `strerror` | the C text on every system, Windows included | same reason |
| Flags `MAGIC_DEBUG`, `MAGIC_CHECK`, `MAGIC_PRESERVE_ATIME`, `MAGIC_NO_CHECK_APPTYPE`, `MAGIC_NO_CHECK_TOKENS`, `MAGIC_NO_COMPRESS_FORK` | honoured | accepted and ignored | no counterpart here |

### Where libmagic's output is undefined

| Case | libmagic 5.48 | This package |
| --- | --- | --- |
| `Extension` on some fat Mach-O binaries | prints `(null)` (a null pointer passed to `printf`) | prints nothing in that place |
| A Windows FILETIME past the year 9999 | prints an uninitialised value that changes between runs | `*Bad* 0x<value>` in CDF summaries, `*Invalid datetime*` for the `qwdate` type |

### Limits of this implementation

| Case | libmagic 5.48 | This package |
| --- | --- | --- |
| CDF (OLE2) files larger than the read limit | goes back to the file for data past the buffer | uses only the bytes read (7 MiB by default), so very large files may be described less fully |
| Corrupt bzip2 data | libbzip2's answer | differs for about 2% of corrupt samples: Go's decoder rejects some invalid Huffman tables libbzip2 accepts, and accepts some damaged blocks it rejects |
| Corrupt or truncated zstd data | libzstd's answer | how much is recovered and which error code is reported can differ |
| xz with filters other than LZMA2 (for example BCJ) | decoded | reported as an options error |
| SCO LZH, pack, lrzip | handed to external programs | not looked into; reported as if `Compress` were off |
| Error text of formats upstream hands to external programs | whatever that program version prints | approximate |
| Back-references in regular expressions | supported by the C library's regex | a rule that uses one loads with a warning and never matches; the upstream database uses none |
| Text of the output-size error | `Output buffer space exceeded N+M` | `output buffer space exceeded` |
| OS/2 application type check | on OS/2 only | not implemented |

### The same as libmagic, though it may surprise

- `Buffer` does no in-depth ELF analysis; neither does `magic_buffer`.
- Without the `Error` flag, `Magic.File` describes a missing file in the
  result and returns no error.
- A file with an invalid line in a magic file does not load.
- Data compressed with compress(1) is reported twice with `Compress`
  (once for `gzip`, once for `uncompress`).
- A description piece over 1,024 bytes is an error, not a shortened
  result.
- Dates are printed in the local time zone unless `WithLocation` says
  otherwise.
- DER lengths are computed in 64 bits. On a 32-bit build this package
  gives the answer of 64-bit libmagic.

## What is implemented

- The complete magic(5) language: all numeric, date, float, string,
  pstring, 16-bit string, search, regex, indirect, name/use, default/clear,
  der, guid, octal, msdos date/time and offset types; masks and operators;
  relative and indirect offsets; conditionals; `!:mime`, `!:ext`,
  `!:apple`, `!:strength`.
- Strength-based ordering with libmagic's tie-breaking.
- Text and encoding detection: ASCII, UTF-8/16/32, Latin-1, extended
  ASCII, EBCDIC, line terminators.
- JSON, CSV, tar, SIMH, CDF/OLE2 and ELF analysis.
- File system objects: directories, symbolic links, devices, FIFOs,
  sockets.
- Compressed files, below.

## Compressed files

With `Compress` (`file -z`) the contents of a compressed file are
described.

| Format | Decoder | Agreement with upstream |
| --- | --- | --- |
| gzip, zlib | written for this package to behave like zlib's `inflate` | valid, truncated and corrupt data match, including error messages |
| xz, lzma, lzip | written for this package from the LZMA specification | valid, truncated and corrupt data match |
| bzip2 | Go's `compress/bzip2` | valid and truncated data match; some corrupt data differs (see above) |
| zstd | `github.com/klauspost/compress/zstd` | valid data matches; corrupt and truncated data can differ |
| LZ4, compress (`.Z`), first entry of a zip file | written for this package to behave like `lz4` and `gzip` | valid data matches; error text is approximate |

Only the first bzip2 stream and the first zstd frame are decoded, as
upstream's single library call does. Decoding stops at the read limit
(`WithBytesMax`) of output.

## How things are done

- **Regular expressions** are POSIX EREs in the C locale. They are
  translated to Go `regexp` syntax with leftmost-longest matching, matched
  one byte per character, with `REG_NEWLINE` semantics.
- **Descriptions** with printf formats are rendered by a small emulation of
  C `printf`, so `%c`, `%#x`, `%lld`, `%g`, widths and precisions behave
  as in C.

## How close it is

For v0.1.0, 5,482 local files were compared under ten flag sets through
`File` and `Buffer`, 109,640 results in all. 212 differ, all of them the
`(null)` case above. The recorded comparison that runs with every test is
described in [CONTRIBUTING.md](../CONTRIBUTING.md#what-the-tests-prove).
