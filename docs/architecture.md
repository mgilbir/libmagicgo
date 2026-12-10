# How it works

A lookup is a fixed sequence of checks, most specific first, and the first
one that recognises the content gives the result. This page draws that
sequence, how `File` gets to the bytes, how the database is loaded, and
where each part lives in the source.

Read this if you want to know what a `NoCheck*` flag removes, why a result
came from one check and not another, or where to start in the code.

## The lookup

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

Drawn: [img/lookup.svg](img/lookup.svg)

- A match in any check, from tar down, ends the lookup; the diagram draws
  that once. With `Continue` the lookup goes on and every match is
  reported.
- The ELF analysis does not produce a result by itself: its text is added
  to the database's description of the binary.
- The database is consulted twice: once for rules that test binary data,
  and once, on text, for rules that test text. Which kind a rule is comes
  from its first line.
- Cancellation (the context variants) is checked between the boxes and
  inside the database match.

## How File reaches the bytes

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

Drawn: [img/file-access.svg](img/file-access.svg)

With `Extension` or `Apple` the first step describes nothing, because
those flags report on content only: whatever the path names is opened and
read. That is the one case in which a FIFO is read rather than described,
and in which a directory gives a read error (`is a directory`), as it does
in libmagic.

The type is taken again from the opened file, because the path may name
something else by then. Memory follows the size of the file, not the read
limit: a 3 KB file costs a 3 KB buffer.

## Loading the database

Source: `New`, `loadDefault`, `loadSource` in `magic.go`; `parse.go`;
`strength.go`.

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

Drawn: [img/loading.svg](img/loading.svg)

## Where things are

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

Drawn: [img/source-map.svg](img/source-map.svg)

Most files follow one upstream C source and say which in their header:
`match.go` follows `softmagic.c`, `parse.go` and `strength.go` follow
`apprentice.c`, `elf.go` is a port of `readelf.c`, and so on. When the
behaviour of a check is in doubt, the upstream source of the same name is
the specification.

## Why a native implementation

Binding the C library with cgo or `purego` would need a matching
`libmagic` shared library and a compiled `magic.mgc` on every target
machine. With purego that also means a `dlopen` at run time and C ABI
details per platform. A native implementation is one static binary that
cross-compiles anywhere and carries its own database. So this project
reimplements the engine and reuses only the data.

The cost is that parity has to be proven rather than assumed; how that is
done is in [CONTRIBUTING.md](../CONTRIBUTING.md#what-the-tests-prove).
