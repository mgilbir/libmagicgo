// Package magic identifies file types by content, like file(1) and libmagic.
//
// It is a pure Go implementation (no cgo) of the libmagic matching engine.
// It reads the magic(5) definitions maintained by the file(1) project, which
// are embedded in the package, and aims to produce the same output as
// libmagic for the same database.
//
// # Entry points
//
// IdentifyFile, IdentifyBuffer, MIMEType and MIMETypeFile use the embedded
// database with default options. For anything else create a Magic with New
// and share it: it is immutable and safe for concurrent use.
//
//	m, err := magic.New(magic.WithFlags(magic.MimeType))
//	mime, err := m.File("photo.jpg") // "image/jpeg"
//
// Magic.File examines a path, Magic.Buffer bytes in memory and Magic.Reader
// a stream. They can describe the same bytes differently: only File does
// the in-depth analysis of ELF binaries and can look at the end of a large
// file. Each has a variant that takes a context.
//
// # Results
//
// Flags select what is reported: a description by default, or a MIME type,
// an encoding, extensions. Content that is not recognised is not an error:
// the result is "data", or "application/octet-stream" with MimeType.
// A result is printable ASCII; other bytes are escaped as \ooo unless Raw
// is set.
//
// # Limits
//
// The work done for one file is bounded by the bytes examined (what File
// and Reader read, see WithBytesMax, or what Buffer is given), not by
// sizes found inside the file, so the package can be run on files that are
// not trusted. The context variants add a deadline.
//
// # Compatibility
//
// The output is that of the libmagic release the embedded database comes
// from (5.48 at present), with a short list of deliberate differences.
// That list, a guide to results and errors, and a description of how a
// lookup works are in the docs directory of the repository
// (https://github.com/mgilbir/libmagicgo).
package magic

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Flags control what is reported. They are the MAGIC_* flags of libmagic
// and have the same numeric values, so a value that works with magic_open()
// means the same thing here. Flags of libmagic that have no counterpart
// (MAGIC_DEBUG, MAGIC_CHECK, MAGIC_PRESERVE_ATIME, MAGIC_NO_CHECK_APPTYPE,
// MAGIC_NO_CHECK_TOKENS, MAGIC_NO_COMPRESS_FORK) are ignored.
type Flags uint32

const (
	// Symlink follows symbolic links and describes what they point to
	// (file -L). Without it a link is described as a link.
	Symlink Flags = 0x0000002
	// Compress looks inside compressed files (file -z) and describes the
	// contents, followed by the compression format in parentheses.
	Compress Flags = 0x0000004
	// Devices looks inside block and character devices (file -s).
	Devices Flags = 0x0000008
	// MimeType reports the MIME type instead of a description.
	MimeType Flags = 0x0000010
	// Continue reports all matches, not just the first one, separated by
	// a newline, a dash and a space. The newline is escaped like any
	// other unprintable character, so the separator is the six
	// characters `\012- ` unless Raw is set as well, when it is "\n- ".
	Continue Flags = 0x0000020
	// Raw does not escape unprintable characters in the output.
	Raw Flags = 0x0000100
	// Error returns operating system errors met while examining a file
	// (stat, open, read, reading or following a symbolic link) as Go
	// errors instead of describing them in the result. libmagic's
	// MAGIC_ERROR still describes a file that exists but cannot be opened
	// ("no read permission"); with Error that is an error as well.
	Error Flags = 0x0000200
	// MimeEncoding reports the MIME encoding (charset).
	MimeEncoding Flags = 0x0000400
	// Apple reports the Apple creator/type.
	Apple Flags = 0x0000800
	// Extension reports a slash-separated list of extensions.
	Extension Flags = 0x1000000
	// CompressTransp looks inside compressed files but only describes the
	// contents (file -Z).
	//
	// It works on its own. In libmagic MAGIC_COMPRESS_TRANSP does nothing
	// unless MAGIC_COMPRESS is set as well; file -Z sets both.
	CompressTransp Flags = 0x2000000

	// The NoCheck flags each leave out one step of a lookup. The steps
	// run in this order: compressed data, tar, JSON, CSV, SIMH, CDF, ELF
	// and the magic database, text.

	// NoCheckCompress does not look inside compressed files even when
	// Compress is set.
	NoCheckCompress Flags = 0x0001000
	// NoCheckTar skips the tar archive check.
	NoCheckTar Flags = 0x0002000
	// NoCheckSoft does not consult the magic database for binary data.
	NoCheckSoft Flags = 0x0004000
	// NoCheckELF skips the analysis of ELF headers that File does.
	NoCheckELF Flags = 0x0010000
	// NoCheckText skips the text checks: the database's text rules and
	// the description of encoding and line terminators.
	NoCheckText Flags = 0x0020000
	// NoCheckCDF skips the CDF (OLE2) check.
	NoCheckCDF Flags = 0x0040000
	// NoCheckCSV skips the CSV check.
	NoCheckCSV Flags = 0x0080000
	// NoCheckEncoding does not detect the text encoding; the MIME
	// encoding is then reported as binary.
	NoCheckEncoding Flags = 0x0200000
	// NoCheckJSON skips the JSON check.
	NoCheckJSON Flags = 0x0400000
	// NoCheckSIMH skips the SIMH tape check.
	NoCheckSIMH Flags = 0x0800000

	// Mime reports both the MIME type and the encoding.
	Mime = MimeType | MimeEncoding
	// noDesc is set when descriptions are not printed.
	noDesc = Extension | Mime | Apple
)

// DefaultBytesMax is the default read limit (see WithBytesMax), the same
// as libmagic's.
const DefaultBytesMax = 7 * 1024 * 1024

// Other default limits, as in libmagic.
const (
	defaultIndirMax = 50
	defaultNameMax  = 150
	defaultRegexMax = 8192
)

//go:embed magic/Magdir
var embedded embed.FS

type database struct {
	entries []*entry // set 0: regular entries, sorted
	names   []*entry // set 1: "name" entries
}

// Magic is a loaded magic database plus lookup options.
type Magic struct {
	dbs   []*database
	flags Flags

	bytesMax  int
	indirMax  int
	nameMax   int
	regexMax  int
	loc       *time.Location
	warnings  []*ParseError
	nameIndex map[string][]*entry
}

// Option configures a Magic.
type Option func(*config) error

type config struct {
	flags    Flags
	sources  []source
	bytesMax int
	indirMax int
	nameMax  int
	regexMax int
	loc      *time.Location
}

// source is one place magic definitions are loaded from. Exactly one of
// builtin, path, fsys and data is set.
type source struct {
	name string // for messages

	builtin bool   // the embedded database
	path    string // a file or directory of the operating system
	fsys    fs.FS  // a file or directory (root) in an fs.FS
	root    string
	data    []byte // an in-memory definition
	hasData bool
}

// WithFlags sets the lookup flags. A later WithFlags replaces an earlier
// one.
func WithFlags(f Flags) Option {
	return func(c *config) error {
		c.flags = f
		return nil
	}
}

// WithMagicFiles loads magic from the given files or directories. Each
// path becomes a separate database, consulted in order, like a
// colon-separated MAGIC path in libmagic.
//
// The files must be magic source files (the magic(5) text format).
// Compiled databases (magic.mgc) are not supported.
//
// Giving any magic source replaces the embedded database. Add
// WithDefaultMagic to have it as well.
//
// At least one path is required, and none may be empty: a list that
// turns out to be empty is an error, not a request for the embedded
// database.
func WithMagicFiles(paths ...string) Option {
	return func(c *config) error {
		if len(paths) == 0 {
			return errors.New("magic: no magic file given")
		}
		for _, p := range paths {
			if p == "" {
				return errors.New("magic: empty magic file path")
			}
			c.sources = append(c.sources, source{path: p, name: p})
		}
		return nil
	}
}

// WithMagicFS loads magic from a file or directory in an fs.FS. See
// WithMagicFiles.
func WithMagicFS(fsys fs.FS, root string) Option {
	return func(c *config) error {
		if fsys == nil {
			return errors.New("magic: nil file system")
		}
		c.sources = append(c.sources, source{fsys: fsys, root: root, name: root})
		return nil
	}
}

// WithMagicData loads magic from an in-memory definition. name is used in
// messages. See WithMagicFiles.
func WithMagicData(name string, data []byte) Option {
	return func(c *config) error {
		c.sources = append(c.sources, source{data: data, hasData: true, name: name})
		return nil
	}
}

// WithDefaultMagic adds the embedded database to the magic sources. It is
// only needed together with WithMagicFiles, WithMagicFS or WithMagicData,
// which otherwise replace the embedded database.
//
// Databases are consulted in the order of the options, and without
// Continue the first database with a match decides. Put WithDefaultMagic
// last to let your own definitions take precedence, first to use them as a
// fallback.
func WithDefaultMagic() Option {
	return func(c *config) error {
		c.sources = append(c.sources, source{builtin: true, name: "magic"})
		return nil
	}
}

// WithBytesMax sets how many bytes File and Reader read (libmagic's
// "bytes" parameter). The default is DefaultBytesMax.
func WithBytesMax(n int) Option {
	return func(c *config) error {
		if n <= 0 {
			return errors.New("magic: bytes max must be positive")
		}
		c.bytesMax = n
		return nil
	}
}

// WithIndirectMax sets how many indirect magic entries may be followed in
// one lookup (libmagic's "indir" parameter, default 50). A lookup that
// needs more fails with an error.
func WithIndirectMax(n int) Option {
	return func(c *config) error {
		if n <= 0 {
			return errors.New("magic: indirect max must be positive")
		}
		c.indirMax = n
		return nil
	}
}

// WithNameMax sets how deep "use" entries may nest in one lookup
// (libmagic's "name" parameter, default 150). A lookup that needs more
// fails with an error.
func WithNameMax(n int) Option {
	return func(c *config) error {
		if n <= 0 {
			return errors.New("magic: name max must be positive")
		}
		c.nameMax = n
		return nil
	}
}

// WithRegexMax sets how many bytes a regex entry looks at (libmagic's
// "regex" parameter, default 8192).
func WithRegexMax(n int) Option {
	return func(c *config) error {
		if n <= 0 {
			return errors.New("magic: regex max must be positive")
		}
		c.regexMax = n
		return nil
	}
}

// WithLocation sets the time zone used for local-time date types. The
// default is time.Local.
func WithLocation(loc *time.Location) Option {
	return func(c *config) error {
		if loc == nil {
			return errors.New("magic: nil location")
		}
		c.loc = loc
		return nil
	}
}

var (
	defaultOnce sync.Once
	defaultDB   *database
	defaultWarn []*ParseError
	defaultErr  error
)

func loadDefault() (*database, []*ParseError, error) {
	defaultOnce.Do(func() {
		defaultDB, defaultWarn, defaultErr = loadSource(source{fsys: embedded, root: "magic/Magdir", name: "magic"})
	})
	return defaultDB, defaultWarn, defaultErr
}

// New returns a Magic using the embedded database unless other magic
// sources are given.
func New(opts ...Option) (*Magic, error) {
	c := config{
		bytesMax: DefaultBytesMax,
		indirMax: defaultIndirMax,
		nameMax:  defaultNameMax,
		regexMax: defaultRegexMax,
		loc:      time.Local,
	}
	for _, o := range opts {
		if err := o(&c); err != nil {
			return nil, err
		}
	}
	m := &Magic{
		flags:    c.flags,
		bytesMax: c.bytesMax,
		indirMax: c.indirMax,
		nameMax:  c.nameMax,
		regexMax: c.regexMax,
		loc:      c.loc,
	}
	if len(c.sources) == 0 {
		c.sources = []source{{builtin: true, name: "magic"}}
	}
	for _, s := range c.sources {
		var db *database
		var w []*ParseError
		var err error
		if s.builtin {
			db, w, err = loadDefault()
		} else {
			db, w, err = loadSource(s)
		}
		if err != nil {
			return nil, err
		}
		m.dbs = append(m.dbs, db)
		m.warnings = append(m.warnings, w...)
	}
	m.nameIndex = map[string][]*entry{}
	for _, db := range m.dbs {
		names := db.names
		for j := 0; j < len(names); j++ {
			if names[j].typ != typeName {
				continue
			}
			k := j + 1
			for k < len(names) && names[k].contLevel != 0 {
				k++
			}
			// First definition wins, as in file_magicfind().
			key := string(cstr(names[j].str))
			if _, dup := m.nameIndex[key]; !dup {
				m.nameIndex[key] = names[j:k]
			}
		}
	}
	return m, nil
}

// Warnings returns the warnings produced while parsing the magic files.
func (m *Magic) Warnings() []*ParseError { return slices.Clone(m.warnings) }

// Flags returns the lookup flags.
func (m *Magic) Flags() Flags { return m.flags }

// WithFlags returns a copy of m that uses different flags. The database is
// shared.
func (m *Magic) WithFlags(f Flags) *Magic {
	c := *m
	c.flags = f
	return &c
}

func (m *Magic) findName(name string) []*entry {
	if e, ok := m.nameIndex[name]; ok {
		return e
	}
	return nil
}

// loadSource parses all magic files of a source into a database.
func loadSource(s source) (*database, []*ParseError, error) {
	l := &loader{}
	if s.hasData {
		l.loadFile(s.name, bytes.NewReader(s.data))
		return l.finish()
	}
	if s.path != "" {
		// Stat the path as given and only then split it, so that "dir/",
		// "..", "/" and volume roots all name what the operating system
		// says they name.
		st, err := os.Stat(s.path)
		if err != nil {
			return nil, nil, fmt.Errorf("magic: cannot read magic file `%s': %w", s.name, err)
		}
		if st.IsDir() {
			s.fsys, s.root = os.DirFS(s.path), "."
		} else {
			s.fsys, s.root = os.DirFS(filepath.Dir(s.path)), filepath.Base(s.path)
		}
	}
	st, err := fs.Stat(s.fsys, s.root)
	if err != nil {
		return nil, nil, fmt.Errorf("magic: cannot read magic file `%s': %w", s.name, err)
	}
	if !st.IsDir() {
		if err := l.loadFSFile(s.fsys, s.root, s.name); err != nil {
			return nil, nil, err
		}
		return l.finish()
	}
	ents, err := fs.ReadDir(s.fsys, s.root)
	if err != nil {
		return nil, nil, fmt.Errorf("magic: cannot read magic directory `%s': %w", s.name, err)
	}
	var names []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		// Like upstream, skip what is not a regular file (after
		// following links): subdirectories, dangling links.
		info, err := fs.Stat(s.fsys, path.Join(s.root, e.Name()))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		// Messages name the file the way the user would: with the
		// separator of the operating system for a directory given as a
		// path, with a slash inside an fs.FS.
		display := path.Join(s.name, n)
		if s.path != "" {
			display = filepath.Join(s.name, n)
		}
		if err := l.loadFSFile(s.fsys, path.Join(s.root, n), display); err != nil {
			return nil, nil, err
		}
	}
	return l.finish()
}

func (l *loader) loadFSFile(fsys fs.FS, name, display string) error {
	f, err := fsys.Open(name)
	if err != nil {
		return fmt.Errorf("magic: cannot read magic file `%s': %w", display, err)
	}
	defer f.Close()
	l.loadFile(display, f)
	return nil
}

func (l *loader) finish() (*database, []*ParseError, error) {
	if len(l.errs) > 0 {
		return nil, l.warnings, &LoadError{Errors: l.errs, Warnings: l.warnings}
	}
	db := &database{
		entries: finalize(l.sets[0]),
		names:   finalize(l.sets[1]),
	}
	return db, l.warnings, nil
}

// LoadError is returned by New when magic files contain errors. Each
// element of Errors is a *ParseError; errors.As finds the first one.
//
// A magic file or directory that cannot be read at all is not a LoadError:
// New returns an error that wraps the operating system error.
type LoadError struct {
	// Errors are the lines that were rejected, and read failures.
	Errors []error
	// Warnings are the warnings produced before loading failed. After a
	// successful load they are available from Magic.Warnings.
	Warnings []*ParseError
}

func (e *LoadError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "magic: %d error(s) in magic files", len(e.Errors))
	for i, err := range e.Errors {
		if i == 5 {
			b.WriteString("; ...")
			break
		}
		b.WriteString("; ")
		b.WriteString(err.Error())
	}
	return b.String()
}

// Unwrap returns the individual errors.
func (e *LoadError) Unwrap() []error { return e.Errors }

// Buffer identifies the contents of a byte slice.
//
// All of data is examined, like magic_buffer() does: the bytes limit
// (WithBytesMax) applies to what File and Reader read, not to data the
// caller already holds.
//
// Buffer does not do the ELF analysis that File does on a file (libmagic
// has the same difference between magic_buffer and magic_file), so the
// description of an ELF binary is shorter.
func (m *Magic) Buffer(data []byte) (string, error) {
	return m.BufferContext(context.Background(), data)
}

// BufferContext is Buffer with a context. See FileContext.
func (m *Magic) BufferContext(ctx context.Context, data []byte) (string, error) {
	return m.identify(ctx, &buffer{fbuf: data})
}

// Reader identifies the data read from r. It reads up to the bytes limit
// (WithBytesMax) and one more byte, to know whether the data was cut short.
// Like Buffer, it does no ELF analysis.
func (m *Magic) Reader(r io.Reader) (string, error) {
	return m.ReaderContext(context.Background(), r)
}

// ReaderContext is Reader with a context. See FileContext. Reading from r
// is not interrupted by the context; that is up to r.
func (m *Magic) ReaderContext(ctx context.Context, r io.Reader) (string, error) {
	if err := context.Cause(ctx); err != nil {
		return "", err
	}
	data, truncated, err := readHead(r, 0, m.bytesMax, headAll)
	if err != nil {
		return "", err
	}
	return m.identify(ctx, &buffer{fbuf: data, truncated: truncated})
}

// How a source is read by readHead.
const (
	// headAll reads until the limit or the end of the data.
	headAll = iota
	// headPipe reads what a pipe has to offer: it stops at the first
	// read that returns less than PIPE_BUF bytes.
	headPipe
	// headOnce stops at the first read that returns less than it asked
	// for, like the single read(2) upstream does on a device.
	headOnce
)

// readHead reads at most limit bytes from r and reports whether more
// data was available. hint is the expected amount of data (0 if unknown).
//
// The memory used follows the data actually read rather than limit, so
// that a small file does not cost a buffer of limit bytes and a very large
// limit is harmless.
func readHead(r io.Reader, hint int64, limit int, how int) (data []byte, truncated bool, err error) {
	const (
		minCap   = 512
		maxChunk = 1 << 20
		// maxTrust is the largest buffer allocated on the word of
		// the hint alone; beyond it the buffer grows with the data.
		maxTrust = 64 << 20
	)
	// One byte more than the hint lets the read that finds the end of
	// the data happen without growing the buffer.
	c := limit
	if hint < int64(limit) {
		c = int(hint) + 1
	}
	if c < minCap {
		c = minCap
	}
	if how != headAll && c > maxChunk {
		// Nothing is known about how much a pipe or device will
		// deliver.
		c = maxChunk
	}
	c = min(c, maxTrust, limit)
	data = make([]byte, 0, c)
	for len(data) < limit {
		// A pipe is always asked for at least PIPE_BUF bytes (or for
		// what the limit leaves), so that a smaller answer means the
		// pipe had no more, not that the buffer was small.
		room := cap(data) - len(data)
		if room == 0 || how == headPipe && room < pipeBuf && cap(data) < limit {
			nc := limit
			if cap(data) <= limit/2 {
				nc = 2 * cap(data)
			}
			grown := make([]byte, len(data), nc)
			copy(grown, data)
			data = grown
		}
		want := cap(data) - len(data)
		n, rerr := r.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if rerr != nil {
			if rerr == io.EOF {
				return data, false, nil
			}
			return data, false, rerr
		}
		if how == headPipe && n < min(want, pipeBuf) || how == headOnce && n < want {
			return data, false, nil
		}
	}
	if how != headAll {
		// Asking a pipe or device for one more byte could block or
		// consume data; a full buffer is taken as cut short.
		return data, true, nil
	}
	var one [1]byte
	for {
		n, rerr := r.Read(one[:])
		if n > 0 {
			return data, true, nil
		}
		if rerr != nil {
			if rerr == io.EOF {
				return data, false, nil
			}
			return data, false, rerr
		}
	}
}

// nonRegularWait is how long File waits for a FIFO or device to deliver
// data. Upstream waits up to 6 x 100 ms in sread() before giving up on a
// pipe.
const nonRegularWait = 600 * time.Millisecond

// deadlineReader bounds each Read of a FIFO or device, so that a source
// that never delivers cannot hold File forever.
type deadlineReader struct{ f *os.File }

func (d deadlineReader) Read(p []byte) (int, error) {
	// SetReadDeadline fails for files the runtime cannot poll. Those
	// are opened with O_NONBLOCK and return EAGAIN instead of blocking.
	_ = d.f.SetReadDeadline(time.Now().Add(nonRegularWait))
	return d.f.Read(p)
}

// File identifies the named file.
//
// Without the Error flag, File follows libmagic: a file that cannot be
// found, opened or (for a link) followed is not an error. The description
// says what went wrong ("cannot open `x' (No such file or directory)",
// "regular file, no read permission") and the returned error is nil. Set
// the Error flag to get a Go error for every operating system failure
// instead; IdentifyFile does.
//
// A failure to read a file that was opened is an error whatever the flags.
//
// File never blocks on a FIFO or a device: they are opened without
// blocking and given a short time to deliver data.
func (m *Magic) File(name string) (string, error) {
	return m.FileContext(context.Background(), name)
}

// FileContext is File with a context. When ctx is cancelled or its
// deadline passes, the lookup stops and returns the context's error.
//
// Cancellation is checked between the steps of the lookup and while the
// magic database is being matched, which is where the time goes for large
// inputs and large databases. A single built-in analysis (compressed data,
// CDF, ELF) and a single read are not interrupted; each of them is bounded.
func (m *Magic) FileContext(ctx context.Context, name string) (string, error) {
	ms := m.newState(ctx)
	if ms.cancelled() {
		return "", ms.err
	}
	if done, err := ms.fsmagic(name); done || err != nil {
		if err != nil {
			return "", err
		}
		return ms.result()
	}
	f, err := openForRead(name)
	if err != nil {
		if m.flags&Error != 0 {
			return "", fmt.Errorf("cannot open `%s': %w", name, err)
		}
		// Like upstream file_or_fd: if the file can be stat'ed but not
		// opened, describe it instead of failing (unreadable_info).
		if st, serr := os.Stat(name); serr == nil {
			ms.unreadableInfo(name, st.Mode())
			return ms.result()
		}
		ms.printf(fmt.Sprintf("cannot open `%s' (%s)", name, errText(err)))
		return ms.result()
	}
	defer f.Close()
	// The type is taken from the opened file, not from the earlier
	// lstat: the path may name something else by now.
	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("cannot stat `%s': %w", name, err)
	}
	var data []byte
	var truncated bool
	switch mode := st.Mode(); {
	case mode.IsRegular():
		data, truncated, err = readHead(f, st.Size(), m.bytesMax, headAll)
	case mode&fs.ModeNamedPipe != 0:
		// A pipe that delivers nothing in time, or fails, is described
		// as unreadable (upstream ignores the read error as well).
		data, truncated, _ = readHead(deadlineReader{f}, 0, m.bytesMax, headPipe)
		if len(data) == 0 {
			ms.unreadableInfo(name, mode)
			return ms.result()
		}
	default:
		data, truncated, err = readHead(deadlineReader{f}, 0, m.bytesMax, headOnce)
	}
	if err != nil {
		return "", fmt.Errorf("cannot read `%s': %w", name, err)
	}
	b := &buffer{
		fbuf:      data,
		hasFile:   true,
		regular:   st.Mode().IsRegular(),
		size:      st.Size(),
		readAt:    f.ReadAt,
		mode:      unixMode(st.Mode()),
		truncated: truncated,
	}
	ms.mode = b.mode
	if err := ms.fileBuffer(b); err != nil {
		return "", err
	}
	return ms.result()
}

// unreadableInfo describes a file that exists but cannot be read
// (unreadable_info()).
func (ms *matchState) unreadableInfo(name string, mode fs.FileMode) {
	if accessible(name, 2) {
		ms.printf("writable, ")
	}
	if accessible(name, 1) {
		ms.printf("executable, ")
	}
	if mode.IsRegular() {
		ms.printf("regular file, ")
	}
	ms.printf("no read permission")
}

func errText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	s := osErrText(err)
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func unixMode(m fs.FileMode) uint32 {
	return uint32(m.Perm())
}

func (m *Magic) newState(ctx context.Context) *matchState {
	return &matchState{m: m, flags: m.flags, ctx: ctx, done: ctx.Done()}
}

func (m *Magic) identify(ctx context.Context, b *buffer) (string, error) {
	ms := m.newState(ctx)
	if err := ms.fileBuffer(b); err != nil {
		return "", err
	}
	return ms.result()
}

func (ms *matchState) result() (string, error) {
	if ms.err != nil {
		return "", ms.err
	}
	return ms.getBuffer(), nil
}

// getBuffer returns the output as file_getbuffer() does: as it is with
// Raw, otherwise with everything but printable ASCII escaped.
func (ms *matchState) getBuffer() string {
	out := ms.out
	if ms.flags&Raw != 0 {
		return string(out)
	}
	return escapeOutput(out)
}

// fileBuffer is the main identification pipeline (file_buffer()).
func (ms *matchState) fileBuffer(b *buffer) error {
	ms.mode = b.mode
	nb := len(b.fbuf)
	def := "data"
	codeMime := "binary"
	m := 0
	rv := 0
	looksText := false
	var enc encodingResult

	if nb == 0 {
		def = "empty"
		goto simple
	} else if nb == 1 {
		def = "very short file (no magic)"
		goto simple
	}

	if ms.flags&NoCheckEncoding == 0 {
		enc = detectEncoding(b.fbuf)
		looksText = enc.looksText
		codeMime = enc.codeMime
	}

	if ms.cancelled() {
		return ms.err
	}
	if ms.flags&NoCheckCompress == 0 {
		if m = ms.zmagic(b); m != 0 {
			// The nested identifications already added the MIME
			// encoding (upstream's done_encoding).
			return ms.err
		}
	}

	if ms.flags&NoCheckTar == 0 {
		if m = ms.isTar(b.fbuf); m != 0 {
			if ms.checkDone() {
				goto done
			}
		}
	}
	if ms.flags&NoCheckJSON == 0 {
		if m = ms.isJSON(b.fbuf); m != 0 {
			if ms.checkDone() {
				goto done
			}
		}
	}
	if ms.flags&NoCheckCSV == 0 {
		if m = ms.isCSV(b.fbuf, looksText, enc.code); m != 0 {
			if ms.checkDone() {
				goto done
			}
		}
	}
	if ms.flags&NoCheckSIMH == 0 {
		if m = ms.isSIMH(b.fbuf); m != 0 {
			if ms.checkDone() {
				goto done
			}
		}
	}
	if ms.cancelled() {
		return ms.err
	}
	if ms.flags&NoCheckCDF == 0 {
		if m = ms.tryCDF(b.fbuf); m != 0 {
			if ms.checkDone() {
				goto done
			}
		}
	}
	if ms.cancelled() {
		return ms.err
	}
	{
		var rbuf []byte
		if ms.flags&NoCheckELF == 0 && nb > 5 && b.hasFile {
			saved := ms.out
			ms.out = nil
			r := ms.tryELF(b)
			rbuf = ms.out
			ms.out = saved
			if r == -1 {
				rbuf = nil
			}
		}
		if ms.flags&NoCheckSoft == 0 {
			m = ms.softmagic(b, flagBinTest, looksText)
			if m == 1 && rbuf != nil {
				ms.printf(string(rbuf))
			}
			if m != 0 {
				if ms.checkDone() {
					goto done
				}
			}
		}
	}
	if ms.cancelled() {
		return ms.err
	}
	if ms.flags&NoCheckText == 0 {
		m = ms.ascmagic(b, looksText)
		if m != 0 {
			goto done
		}
	}

simple:
	if m == 0 {
		rv = ms.fileDefault(nb)
		if rv == 0 {
			ms.printf(def)
		}
	}
done:
	ms.trimSeparator()
	if ms.flags&MimeEncoding != 0 {
		if ms.flags&MimeType != 0 {
			ms.printf("; charset=")
		}
		ms.printf(codeMime)
	}
	if ms.err != nil {
		return ms.err
	}
	return nil
}

// checkDone is called after a test matched. It reports whether the lookup
// is finished: always without Continue, and when it was cancelled.
func (ms *matchState) checkDone() bool {
	if ms.flags&Continue == 0 || ms.cancelled() {
		return true
	}
	ms.separator()
	return false
}

func (ms *matchState) fileDefault(nb int) int {
	if ms.flags&Mime != 0 {
		if ms.flags&MimeType != 0 {
			if nb != 0 {
				ms.printf("application/octet-stream")
			} else {
				ms.printf("application/x-empty")
			}
		}
		return 1
	}
	if ms.flags&Apple != 0 {
		ms.printf("UNKNUNKN")
		return 1
	}
	if ms.flags&Extension != 0 {
		ms.printf("???")
		return 1
	}
	return 0
}

// Default database helpers.

var (
	defaultMagicOnce sync.Once
	defaultMagic     *Magic
	defaultMagicErr  error
)

func getDefault() (*Magic, error) {
	defaultMagicOnce.Do(func() {
		defaultMagic, defaultMagicErr = New()
	})
	return defaultMagic, defaultMagicErr
}

// IdentifyBuffer describes data using the embedded database.
func IdentifyBuffer(data []byte) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.Buffer(data)
}

// IdentifyFile describes the named file using the embedded database.
//
// A file that cannot be examined (it does not exist, cannot be opened or
// read, or is a broken symbolic link) is reported as an error that wraps
// the operating system error, so errors.Is(err, fs.ErrNotExist) works.
// Use New and Magic.File for libmagic's behaviour of describing the
// failure in the result.
//
// A symbolic link is described as a link; use New(WithFlags(Symlink)) to
// describe what it points to.
func IdentifyFile(name string) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.WithFlags(Error).File(name)
}

// MIMETypeFile returns the MIME type of the named file using the embedded
// database. Like IdentifyFile, it reports a file that cannot be examined as
// an error.
func MIMETypeFile(name string) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.WithFlags(MimeType | Error).File(name)
}

// MIMEType returns the MIME type of data using the embedded database.
func MIMEType(data []byte) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.WithFlags(MimeType).Buffer(data)
}
