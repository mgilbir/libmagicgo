# Changelog

Behaviour changes are marked **Changed**. Differences from libmagic are
listed in [docs/compatibility.md](docs/compatibility.md).

## v0.2.0 — 2026-12-10

- **Changed:** `WithMagicFiles()` with no path is an error
  (`magic: no magic file given`). It used to be accepted and left the
  embedded database in use.
- Documentation split into a short README and pages under `docs/`; the
  package reference says what a result and an error look like.
- The diagrams, the links and the results quoted in the documentation are
  checked in CI.

## v0.1.0 — 2026-12-10

First release. Magic database of file 5.48.

Compared with the initial import of the code:

- **Changed:** `Flags` constants carry libmagic's `MAGIC_*` numeric
  values.
- **Changed:** output is escaped as libmagic does in the C locale: every
  byte outside printable ASCII becomes `\ooo`. `Raw` returns the bytes
  unchanged.
- **Changed:** `Buffer` examines everything it is given instead of
  stopping at the read limit.
- **Changed:** `IdentifyFile` returns a Go error for a file that cannot be
  examined; the `Error` flag covers every operating system failure.
- **Changed:** work on one file is bounded: CDF allocations, ELF reads and
  the decompressors no longer follow sizes found in the file. A crafted
  ELF file can end in `can't read elf section at N`.
- **Changed:** a Windows FILETIME past the year 9999 prints `*Bad* 0x...`
  or `*Invalid datetime*` instead of the Unix epoch.
- Added: `WithDefaultMagic`, `WithIndirectMax`, `WithNameMax`,
  `WithRegexMax`, `MIMETypeFile`, `FileContext`, `BufferContext`,
  `ReaderContext`.
- Added: a compiled `magic.mgc` is rejected with a clear error;
  `LoadError` and `ParseError` say why a line was rejected and unwrap.
- Fixed: rules were classified as text or binary from their continuation
  lines; `File` could block on a FIFO; relative symbolic links through a
  linked directory were reported as broken; panics on 32-bit platforms in
  the lz4, zip, gzip and compress decoders; tar and DER edge cases.
- Added: CI on Linux, macOS, Windows and 32-bit Linux; golden results
  recorded from libmagic 5.48; runnable examples.
