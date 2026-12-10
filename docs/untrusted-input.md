# Running on files you do not trust

The work done for one file is bounded by how much is read from it, never
by numbers found inside it. You still have to choose the read limit, set a
deadline, and treat an error for one file as saying nothing about the
next.

A setup for scanning uploads:

```go
m, err := magic.New(
	magic.WithFlags(magic.MimeType|magic.Error),
	magic.WithBytesMax(1<<20), // enough for almost every format
)

ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
defer cancel()
mime, err := m.FileContext(ctx, path)
```

## What you must do yourself

- **Bound what you pass to `Buffer`.** `File` and `Reader` stop at the
  read limit. `Buffer` examines everything it is given, and the cost of a
  lookup grows with it.
- **Set a deadline** with a context variant. Cancellation is checked
  between the steps of a lookup and while the database is matched. One
  built-in analysis (compressed data, CDF, ELF) and one read are not
  interrupted, but each is bounded as listed below.
- **Do not let one error stop a batch.** A file can be built to produce
  `output buffer space exceeded` instead of a result; a very long
  interpreter path in an ELF file is enough.
- **Treat magic files as code.** Your own magic files are trusted input:
  a rule can make every lookup slow. Do not load them from users.
- **Do not trust the answer for security decisions.** A file can be
  several things at once. The result says what the content looks like to
  the magic database, not that it is safe to open.

## What is bounded for you

| What | Bound | Change it with |
| --- | --- | --- |
| Bytes read by `File` and `Reader` | the read limit, 7 MiB | `WithBytesMax` |
| Waiting for a FIFO or a device, in the cases where one is read | 600 ms | not configurable |
| Decompressed output with `Compress` | the read limit; time and memory proportional to the input plus that limit, whatever the headers claim. For zstd the window is at most the limit plus 256 KiB | `WithBytesMax` |
| CDF (OLE2) analysis | memory at most 24 times the bytes examined plus 64 KiB | follows the read limit |
| ELF analysis | at most 8 MiB read in at most 131,072 reads; a fixed few KiB of memory | not configurable |
| Entries followed in the database | 50 indirect, 150 nested names | `WithIndirectMax`, `WithNameMax` |
| Bytes a regex rule looks at | 8192 | `WithRegexMax` |
| Length of a result | 1 MiB; 1,024 bytes per piece | not configurable |
| Characters in a result | printable ASCII only, unless `Raw` is set | `Raw` |

A real ELF binary needs a few hundred reads. One built to need more than
the allowance is described up to that point, followed by
`can't read elf section at N`. libmagic has no such allowance; see
[compatibility.md](compatibility.md).

## How this is tested

Each bound has a test that builds the worst input and measures time,
reads and allocation; the decoders, the CDF reader and the ELF reader are
also fuzzed with the bounds asserted. See
[CONTRIBUTING.md](../CONTRIBUTING.md#what-the-tests-prove).
