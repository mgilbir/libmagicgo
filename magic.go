// Package magic identifies file types by content, like file(1) and libmagic.
//
// It is a pure Go implementation (no cgo) of the libmagic matching engine.
// It reads the magic(5) definitions maintained by the file(1) project, which
// are embedded in the package, and aims to produce the same output as
// libmagic for the same database.
//
// A *Magic is safe for concurrent use.
package magic

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// Flags control what is reported, mirroring the MAGIC_* flags of libmagic.
type Flags uint32

const (
	// Continue reports all matches, not just the first one, separated by
	// "\n- ".
	Continue Flags = 1 << iota
	// MimeType reports the MIME type instead of a description.
	MimeType
	// MimeEncoding reports the MIME encoding (charset).
	MimeEncoding
	// Apple reports the Apple creator/type.
	Apple
	// Extension reports a slash-separated list of extensions.
	Extension
	// Raw does not escape unprintable characters in the output.
	Raw
	// Preserve atime etc. are not applicable; the following disable
	// individual tests.
	NoCheckCompress
	NoCheckTar
	NoCheckSoft
	NoCheckText
	NoCheckCDF
	NoCheckCSV
	NoCheckELF
	NoCheckEncoding
	NoCheckJSON
	NoCheckSIMH
	// Symlink follows symbolic links (the default of file -L).
	Symlink
	// Devices looks inside block and character devices.
	Devices
	// Error treats OS errors while opening files as real errors instead of
	// reporting them in the result.
	Error
	// Compress looks inside compressed files (file -z) and describes the
	// contents, followed by the compression format in parentheses.
	Compress
	// CompressTransp looks inside compressed files but only describes the
	// contents (file -Z).
	CompressTransp

	// Mime reports both the MIME type and the encoding.
	Mime = MimeType | MimeEncoding
	// noDesc is set when descriptions are not printed.
	noDesc = Extension | Mime | Apple
)

// Default limits, as in libmagic.
const (
	DefaultBytesMax = 7 * 1024 * 1024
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
	loc      *time.Location
}

type source struct {
	fsys  fs.FS
	root  string
	name  string
	files map[string][]byte
}

// WithFlags sets the lookup flags.
func WithFlags(f Flags) Option {
	return func(c *config) error {
		c.flags = f
		return nil
	}
}

// WithMagicFiles loads magic from the given files or directories instead of
// the embedded database. Each path becomes a separate database, consulted in
// order, like a colon-separated MAGIC path in libmagic.
func WithMagicFiles(paths ...string) Option {
	return func(c *config) error {
		for _, p := range paths {
			abs := p
			c.sources = append(c.sources, source{fsys: os.DirFS(path.Dir(toSlash(abs))), root: path.Base(toSlash(abs)), name: p})
		}
		return nil
	}
}

// WithMagicFS loads magic from a file or directory in an fs.FS.
func WithMagicFS(fsys fs.FS, root string) Option {
	return func(c *config) error {
		c.sources = append(c.sources, source{fsys: fsys, root: root, name: root})
		return nil
	}
}

// WithMagicData loads magic from an in-memory definition.
func WithMagicData(name string, data []byte) Option {
	return func(c *config) error {
		c.sources = append(c.sources, source{files: map[string][]byte{name: data}, name: name})
		return nil
	}
}

// WithBytesMax sets how many bytes of a file are examined.
func WithBytesMax(n int) Option {
	return func(c *config) error {
		if n <= 0 {
			return errors.New("magic: bytes max must be positive")
		}
		c.bytesMax = n
		return nil
	}
}

// WithLocation sets the time zone used for local-time date types. The
// default is time.Local.
func WithLocation(loc *time.Location) Option {
	return func(c *config) error {
		c.loc = loc
		return nil
	}
}

func toSlash(p string) string { return strings.ReplaceAll(p, string(os.PathSeparator), "/") }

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
	c := config{bytesMax: DefaultBytesMax, loc: time.Local}
	for _, o := range opts {
		if err := o(&c); err != nil {
			return nil, err
		}
	}
	m := &Magic{
		flags:    c.flags,
		bytesMax: c.bytesMax,
		indirMax: defaultIndirMax,
		nameMax:  defaultNameMax,
		regexMax: defaultRegexMax,
		loc:      c.loc,
	}
	if len(c.sources) == 0 {
		db, w, err := loadDefault()
		if err != nil {
			return nil, err
		}
		m.dbs = []*database{db}
		m.warnings = w
	} else {
		for _, s := range c.sources {
			db, w, err := loadSource(s)
			if err != nil {
				return nil, err
			}
			m.dbs = append(m.dbs, db)
			m.warnings = append(m.warnings, w...)
		}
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
func (m *Magic) Warnings() []*ParseError { return m.warnings }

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
	if s.files != nil {
		names := make([]string, 0, len(s.files))
		for n := range s.files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			l.loadFile(n, strings.NewReader(string(s.files[n])))
		}
	} else {
		st, err := fs.Stat(s.fsys, s.root)
		if err != nil {
			return nil, nil, fmt.Errorf("magic: cannot read magic file `%s': %w", s.name, err)
		}
		if st.IsDir() {
			ents, err := fs.ReadDir(s.fsys, s.root)
			if err != nil {
				return nil, nil, err
			}
			var names []string
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), ".") {
					continue
				}
				info, err := fs.Stat(s.fsys, path.Join(s.root, e.Name()))
				if err != nil || !info.Mode().IsRegular() {
					continue
				}
				names = append(names, e.Name())
			}
			sort.Strings(names)
			for _, n := range names {
				f, err := s.fsys.Open(path.Join(s.root, n))
				if err != nil {
					return nil, nil, err
				}
				l.loadFile(path.Join(s.name, n), f)
				f.Close()
			}
		} else {
			f, err := s.fsys.Open(s.root)
			if err != nil {
				return nil, nil, err
			}
			l.loadFile(s.name, f)
			f.Close()
		}
	}
	if len(l.errs) > 0 {
		return nil, l.warnings, &LoadError{Errors: l.errs, Warnings: l.warnings}
	}
	db := &database{
		entries: finalize(l.sets[0]),
		names:   finalize(l.sets[1]),
	}
	return db, l.warnings, nil
}

// LoadError is returned when magic files contain errors.
type LoadError struct {
	Errors   []error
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

// Buffer identifies the contents of a byte slice.
func (m *Magic) Buffer(data []byte) (string, error) {
	if len(data) > m.bytesMax {
		data = data[:m.bytesMax]
	}
	b := &buffer{fbuf: data}
	return m.identify(b)
}

// Reader identifies the data read from r (up to the bytes limit).
func (m *Magic) Reader(r io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(m.bytesMax)))
	if err != nil {
		return "", err
	}
	return m.Buffer(data)
}

// File identifies the named file.
func (m *Magic) File(name string) (string, error) {
	ms := m.newState()
	if done, err := ms.fsmagic(name); done || err != nil {
		if err != nil {
			return "", err
		}
		return ms.result()
	}
	f, err := os.Open(name)
	if err != nil {
		// Like upstream file_or_fd: if the file can be stat'ed but not
		// opened, describe it instead of failing (unreadable_info).
		if st, serr := os.Stat(name); serr == nil {
			if accessible(name, 2) {
				ms.printf("writable, ")
			}
			if accessible(name, 1) {
				ms.printf("executable, ")
			}
			if st.Mode().IsRegular() {
				ms.printf("regular file, ")
			}
			ms.printf("no read permission")
			return ms.result()
		}
		if m.flags&Error != 0 {
			return "", err
		}
		ms.printf(fmt.Sprintf("cannot open `%s' (%s)", name, errText(err)))
		return ms.result()
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	data := make([]byte, m.bytesMax)
	n, err := io.ReadFull(f, data)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return "", fmt.Errorf("cannot read `%s': %w", name, err)
	}
	data = data[:n]
	b := &buffer{
		fbuf:    data,
		hasFile: true,
		regular: st.Mode().IsRegular(),
		size:    st.Size(),
		readAt:  f.ReadAt,
		mode:    unixMode(st.Mode()),
	}
	ms.mode = b.mode
	if err := ms.fileBuffer(b); err != nil {
		return "", err
	}
	return ms.result()
}

func errText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	s := err.Error()
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func unixMode(m fs.FileMode) uint32 {
	return uint32(m.Perm())
}

func (m *Magic) newState() *matchState {
	return &matchState{m: m, flags: m.flags}
}

func (m *Magic) identify(b *buffer) (string, error) {
	ms := m.newState()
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

// getBuffer returns the output with unprintable characters escaped, like
// file_getbuffer() in a UTF-8 locale.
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

	if ms.flags&NoCheckCompress == 0 {
		if m = ms.zmagic(b); m != 0 {
			// The nested identifications already added the MIME
			// encoding (upstream's done_encoding).
			return ms.err
		}
	}

	if ms.flags&NoCheckTar == 0 {
		if m = ms.isTar(b.fbuf); m != 0 {
			if ms.checkDone(&rv) {
				goto done
			}
		}
	}
	if ms.flags&NoCheckJSON == 0 {
		if m = ms.isJSON(b.fbuf); m != 0 {
			if ms.checkDone(&rv) {
				goto done
			}
		}
	}
	if ms.flags&NoCheckCSV == 0 {
		if m = ms.isCSV(b.fbuf, looksText, enc.code); m != 0 {
			if ms.checkDone(&rv) {
				goto done
			}
		}
	}
	if ms.flags&NoCheckSIMH == 0 {
		if m = ms.isSIMH(b.fbuf); m != 0 {
			if ms.checkDone(&rv) {
				goto done
			}
		}
	}
	if ms.flags&NoCheckCDF == 0 {
		if m = ms.tryCDF(b.fbuf); m != 0 {
			if ms.checkDone(&rv) {
				goto done
			}
		}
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
				if ms.checkDone(&rv) {
					goto done
				}
			}
		}
	}
	if ms.flags&NoCheckText == 0 {
		m = ms.ascmagic(b, looksText)
		if m != 0 {
			goto done
		}
	}

simple:
	if m == 0 {
		m = 1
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

func (ms *matchState) checkDone(rv *int) bool {
	if ms.flags&Continue == 0 {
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
func IdentifyFile(name string) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.File(name)
}

// MIMEType returns the MIME type of data using the embedded database.
func MIMEType(data []byte) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.WithFlags(MimeType).Buffer(data)
}
