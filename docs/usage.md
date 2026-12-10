# Using the package

How to call `magic`, read what comes back and handle what goes wrong. For
every option, flag and default, see the package reference
(`go doc -all github.com/mgilbir/libmagicgo`); this page does not repeat it.

The short version:

```go
m, err := magic.New(magic.WithFlags(magic.MimeType | magic.Error))
if err != nil {
	return err // only when your own magic files or options are wrong
}
mime, err := m.File(path)
if err != nil {
	return err // the file could not be examined
}
if mime == "application/octet-stream" {
	// content not recognised
}
```

Create the `*Magic` once and share it; it is immutable and safe for
concurrent use. `m.WithFlags(f)` gives a copy with other flags that shares
the loaded database, so switching between a description and a MIME type
costs nothing.

Contents: [choosing an entry point](#choosing-an-entry-point) ·
[what a result looks like](#what-a-result-looks-like) · [errors](#errors) ·
[your own magic files](#your-own-magic-files) ·
[limits and deadlines](#limits-and-deadlines)

## Choosing an entry point

| You have | Use | Reads | Notes |
| --- | --- | --- | --- |
| a path | `File` | at most the read limit (`WithBytesMax`, 7 MiB) | also describes directories, links, devices; analyses ELF binaries in depth |
| bytes in memory | `Buffer` | everything you pass | you decide how much to pass |
| a stream | `Reader` | at most the read limit | cannot look at the end of the data |

`IdentifyFile`, `IdentifyBuffer`, `MIMEType` and `MIMETypeFile` are
shortcuts that use the embedded database and default options. The two file
shortcuts set the `Error` flag.

Each of `File`, `Buffer` and `Reader` has a variant that takes a
`context.Context`; see [limits and deadlines](#limits-and-deadlines).

The same bytes can give different results through different entry points:

- **ELF binaries.** `File` reads section and program headers from the file
  and adds the interpreter, build ID and "stripped". `Buffer` and `Reader`
  give the shorter description from the database alone. libmagic's
  `magic_file` and `magic_buffer` differ in the same way.
- **Data at the end.** Some rules look at offsets from the end of the
  file. `File` reads the tail of a file larger than the read limit for
  them; `Reader` cannot.
- **Empty input.** `File` on an empty file reports MIME type
  `inode/x-empty`; `Buffer` on zero bytes reports `application/x-empty`.

What `File` does before it reads, and what it reports for things that are
not regular files, is drawn in
[architecture.md](architecture.md#how-file-reaches-the-bytes). It never
blocks: a FIFO is described without being read, and when one is read
(with `Extension` or `Apple`), or a device is (with `Devices`), it gets
600 ms to deliver data.

## What a result looks like

The flags select what is reported. With no flag you get a description.

| Flags | Recognised content | Not recognised | Empty input | One byte |
| --- | --- | --- | --- | --- |
| none | `PNG image data, 16 x 16, 8-bit/color RGBA, non-interlaced` | `data` | `empty` | `very short file (no magic)` |
| `MimeType` | `image/png` | `application/octet-stream` | `application/x-empty` (`inode/x-empty` from `File`) | `application/octet-stream` |
| `MimeEncoding` | `binary`, `us-ascii`, `utf-8`, ... | `binary` | `binary` | `binary` |
| `Mime` (both) | `image/png; charset=binary` | `application/octet-stream; charset=binary` | `application/x-empty; charset=binary` | `application/octet-stream; charset=binary` |
| `Extension` | `png`, or a list such as `jpeg/jpg/jpe/jfif` | `???` | `???` | `???` |
| `Apple` | creator and type, 8 characters | `UNKNUNKN` | `UNKNUNKN` | `UNKNUNKN` |

Things to know when you parse a result:

- **Escaping.** Every byte that is not printable ASCII is written as a
  backslash and three octal digits. A file name or a string taken from the
  file cannot put control characters or UTF-8 into your logs. With `Raw`
  the bytes come through unchanged.
- **Several matches.** With `Continue`, all matches are reported, joined
  by a newline, a dash and a space. Because of the escaping, that
  separator arrives as the six characters `\012- ` unless you also set
  `Raw`:

  ```go
  s, _ := m.WithFlags(magic.Continue).Buffer(data)
  parts := strings.Split(s, `\012- `)

  s, _ = m.WithFlags(magic.Continue | magic.Raw).Buffer(data)
  parts = strings.Split(s, "\n- ")
  ```

- **Compressed content.** With `Compress` the contents are described,
  followed by the container in parentheses:
  `ASCII text (gzip compressed data, original size modulo 2^32 12)`.
  With `Mime` as well:
  `text/plain; charset=us-ascii compressed-encoding=application/gzip; charset=binary`.
  `CompressTransp` describes only the contents: `ASCII text`.
- **Things that are not regular files** (through `File`): `directory`,
  `symbolic link to <target>`, `broken symbolic link to <target>`,
  `socket`, `fifo (named pipe)`, `character special (<major>/<minor>)`,
  `block special (<major>/<minor>)`. With `MimeType`: `inode/directory`,
  `inode/symlink`, and so on. A link is followed when `Symlink` is set.
- **Dates** inside a description that are local times are printed in the
  time zone given by `WithLocation`, by default the machine's
  (`time.Local`). Set `WithLocation(time.UTC)` for results that do not
  depend on where the program runs.

## Errors

A result and an error never come together: when the error is not nil the
string is empty.

| When | Error | How to test | Notes |
| --- | --- | --- | --- |
| `New`: an option value is invalid | `magic: bytes max must be positive`, `magic: nil location`, `magic: empty magic file path`, `magic: no magic file given`, ... | message only | |
| `New`: a magic file or directory cannot be read | ``magic: cannot read magic file `x': ...`` | `errors.Is(err, fs.ErrNotExist)` and the like | wraps the operating system error |
| `New`: a magic file does not parse, or a read fails halfway | `*LoadError` | `errors.As(err, &le)`; each `le.Errors[i]` is a `*ParseError` with file, line and reason | a compiled `magic.mgc` is reported this way, with a message that says so |
| `File`: the file cannot be found, opened or its link followed, **with** the `Error` flag | ``cannot stat `x': ...``, ``cannot open `x': ...``, `broken symbolic link to x: ...` | `errors.Is(err, fs.ErrNotExist)`, `fs.ErrPermission` | |
| `File`: the same, **without** the `Error` flag | none; the result says ``cannot open `x' (No such file or directory)`` or `regular file, no read permission` | compare the string | this is libmagic's behaviour |
| `File`: reading an opened file fails | ``cannot read `x': ...`` | wraps the operating system error | always an error, whatever the flags. A directory with `Extension` or `Apple` ends here (`is a directory`), as in libmagic |
| `Reader`: the reader fails | the reader's error | | |
| any lookup: one piece of the description is over 1,024 bytes, or the whole over 1 MiB | `output buffer space exceeded` | message only | a file can cause this on purpose; see [untrusted-input.md](untrusted-input.md) |
| any lookup: the database nests too deep for this content | `indirect count (N) exceeded`, `name use count (N) exceeded` | message only | limits set by `WithIndirectMax`, `WithNameMax` |
| a context variant: cancelled or past its deadline | the context's error | `errors.Is(err, context.DeadlineExceeded)`, `context.Canceled` | |

The text of an operating system error inside a *result* is the C text
(`No such file or directory`) on every system, Windows included.

`IdentifyFile` and `MIMETypeFile` always behave as with the `Error` flag.

## Your own magic files

Magic files are text in the magic(5) format. Three options load them:
`WithMagicFiles(paths...)` from files or directories,
`WithMagicFS(fsys, root)` from an `fs.FS`, `WithMagicData(name, data)` from
memory.

Giving any of them **replaces** the embedded database. Add
`WithDefaultMagic()` to keep it. The order of the options is the order in
which the databases are consulted, and the first database with a match
decides:

```go
rules := "0\tstring\tACME1\tAcme widget file, version 1\n" +
	"!:mime\tapplication/x-acme\n"

// Your rules first, the embedded database as the fallback.
m, err := magic.New(
	magic.WithMagicData("acme", []byte(rules)),
	magic.WithDefaultMagic(),
)
```

Put `WithDefaultMagic()` first to make your rules the fallback instead.

A file with an invalid line does not load, as in libmagic:

```go
_, err := magic.New(magic.WithMagicData("broken", []byte("0 nosuchtype x description\n")))
var le *magic.LoadError
if errors.As(err, &le) {
	for _, e := range le.Errors {
		fmt.Println(e) // broken, 1: invalid magic line: type `nosuchtype x description' invalid
	}
}
```

Lines that load but look wrong produce warnings; read them with
`m.Warnings()`.

Not supported: compiled databases (`magic.mgc`), which fail to load, and
back-references in regular expressions: a rule that uses one loads with a
warning and never matches.

`WithMagicFiles()` with no path at all is an error
(`magic: no magic file given`), so a path list that turns out to be empty
cannot silently put the embedded database in place of your rules.

How loading works is drawn in
[architecture.md](architecture.md#loading-the-database).

## Limits and deadlines

| Setting | Option | Default | Effect |
| --- | --- | --- | --- |
| read limit | `WithBytesMax(n)` | 7 MiB | how much `File` and `Reader` read, and how much decompressed output is produced with `Compress` |
| indirect limit | `WithIndirectMax(n)` | 50 | how many indirect entries one lookup may follow |
| name limit | `WithNameMax(n)` | 150 | how deep named entries may nest |
| regex window | `WithRegexMax(n)` | 8192 | how many bytes a regex entry looks at |

`FileContext`, `BufferContext` and `ReaderContext` stop when the context
is cancelled or its deadline passes. Cancellation is checked between the
steps of a lookup and while the database is matched. One built-in analysis
(compressed data, CDF, ELF) and one read are not interrupted; each has its
own bound. Reading from an `io.Reader` is not interrupted either: that is
up to the reader.

```go
ctx, cancel := context.WithTimeout(ctx, time.Second)
defer cancel()
s, err := m.FileContext(ctx, path)
```

For files you do not trust, read [untrusted-input.md](untrusted-input.md).
