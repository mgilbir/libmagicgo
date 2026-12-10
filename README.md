# libmagicgo

A pure Go implementation of [libmagic](https://github.com/file/file), the
library behind the `file` command. It tells you what a file is from its
content: a description (`PNG image data, 16 x 16, ...`), a MIME type, an
encoding or an extension.

Reach for it when you want `file`'s answers without cgo, a shared library
or a `magic.mgc` on the target machine. The magic database is embedded, so
the result is one static binary that cross-compiles anywhere.

```
go get github.com/mgilbir/libmagicgo
```

Requires Go 1.25 or later. Tested on Linux, macOS and Windows, 64-bit and
32-bit. The package is named `magic`.

```go
import magic "github.com/mgilbir/libmagicgo"

desc, err := magic.IdentifyFile("photo.jpg")   // "JPEG image data, JFIF standard 1.01, ..."
mime, err := magic.MIMEType(data)              // "image/png"
mime, err = magic.MIMETypeFile("photo.jpg")    // "image/jpeg"

m, err := magic.New(magic.WithFlags(magic.Mime))
s, err := m.File("notes.txt")                  // "text/plain; charset=us-ascii"
```

A `*magic.Magic` is immutable and safe for concurrent use: create one and
share it. The embedded database is parsed once per process, on first use,
which takes about 20 ms.

## Five things to know

1. **Unknown content is a result, not an error.** It is `data`, or
   `application/octet-stream` with `MimeType`. See
   [what a result looks like](docs/usage.md#what-a-result-looks-like).
2. **A missing file is an error from `IdentifyFile` and `MIMETypeFile`, but
   not from `Magic.File`**, which describes the problem in the result as
   libmagic does, unless you set the `Error` flag. See
   [errors](docs/usage.md#errors).
3. **`File`, `Buffer` and `Reader` differ.** `File` and `Reader` read at
   most 7 MiB; `Buffer` examines all it is given. Only `File` analyses ELF
   binaries in depth. See
   [choosing an entry point](docs/usage.md#choosing-an-entry-point).
4. **Results are printable ASCII.** Other bytes are escaped as octal
   (`caf\303\251`). Set `Raw` to get them as they are.
5. **The output is libmagic's, with documented exceptions.** The aim is
   the same output as libmagic 5.48 for the same database. The deliberate
   differences are listed in [docs/compatibility.md](docs/compatibility.md).

## Documentation

| If you want to | Read |
| --- | --- |
| call the package: entry points, results, errors, your own magic files | [docs/usage.md](docs/usage.md) |
| look up an option, a flag or a default | the package reference: `go doc -all github.com/mgilbir/libmagicgo`, or [pkg.go.dev](https://pkg.go.dev/github.com/mgilbir/libmagicgo), with runnable examples |
| know where the output differs from libmagic | [docs/compatibility.md](docs/compatibility.md) |
| run it on files you do not trust | [docs/untrusted-input.md](docs/untrusted-input.md) |
| understand how a lookup works | [docs/architecture.md](docs/architecture.md) |
| change the code, run the tests, update the database | [CONTRIBUTING.md](CONTRIBUTING.md) |
| see what changed in a release | [CHANGELOG.md](CHANGELOG.md) |

## Status

Version 0.x: the API may still change.

Implemented: the complete magic(5) language; text and encoding detection;
JSON, CSV, tar, SIMH, CDF/OLE2 and ELF analysis; file system objects;
looking inside compressed files. Not implemented: compiled `magic.mgc`
databases and the OS/2 application type check. Details are in
[docs/compatibility.md](docs/compatibility.md).

## Dependencies and license

The only third-party module is `github.com/klauspost/compress`, used for
zstd (BSD 3-Clause; its xxhash part is MIT).

The Go code is under the BSD 2-Clause license (`LICENSE`). The magic
database (`magic/`) and the test corpus (`testdata/upstream/`) come from
the file(1) project, Copyright (c) Ian F. Darwin, Christos Zoulas and
contributors, under the license in `magic/COPYING`. Several Go files are
ports of its C sources; each says so in its header. See `NOTICE`.
