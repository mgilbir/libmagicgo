package magic

import (
	"strings"
	"testing"
)

// bufferAs runs the full identification on data with the given flags.
func bufferAs(t *testing.T, flags Flags, data []byte) string {
	t.Helper()
	m, err := New(WithFlags(flags))
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.Buffer(data)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestJSONParse(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		{`{}`, 1},
		{`[]`, 1},
		{` {"a": 1} `, 1},
		{`{"a": [1, 2.5, -3e10, 1E+2, 0.5e-1], "b": {"c": null}}`, 1},
		{`{"s": "esc \" \\ \/ \b \f \n \r \t é ꯍ"}`, 1},
		{`{"s": "bad \x"}`, 0},
		{`{"s": "bad \u12g4"}`, 0},
		{`{"s": "short \u12"}`, 0},
		{"{\"s\": \"nul \x00\"}", 0},
		{`[true, false, null]`, 1},
		{`[tru]`, 0},
		{`[nul, 1]`, 0},
		// Scalars alone are valid JSON but are not reported.
		{`"string"`, 0},
		{`123`, 0},
		{`true`, 0},
		// Numbers.
		{`[-]`, 0},
		{`[1e]`, 0},
		{`[.5]`, 1},
		{`[1.]`, 1},
		// Structural errors.
		{`{"a" 1}`, 0},
		{`{a: 1}`, 0},
		// Like upstream, a trailing comma is tolerated.
		{`{"a": 1,}`, 1},
		{`[1, 2,]`, 1},
		{`[1 2]`, 0},
		{`{"a": 1`, 0},
		{`[1, 2`, 0},
		// Trailing data.
		{`{} x`, 0},
		{`{} []`, 0},
		// Newline delimited JSON: the second value must start with the
		// same character as the first.
		{"{\"a\":1}\n{\"a\":2}\n", 2},
		{"[1]\n[2]\n[3]\n", 2},
		{"{\"a\":1}\n{\"a\":2", 0},
		{"  ", 0},
		{"", 0},
	}
	for _, tc := range tests {
		if got := jsonParse([]byte(tc.in)); got != tc.want {
			t.Errorf("jsonParse(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestJSONDepth(t *testing.T) {
	// Each array adds two levels; the parser gives up above level 500.
	ok := strings.Repeat("[", 251) + strings.Repeat("]", 251)
	if got := jsonParse([]byte(ok)); got != 1 {
		t.Errorf("depth 251: got %d, want 1", got)
	}
	deep := strings.Repeat("[", 252) + strings.Repeat("]", 252)
	if got := jsonParse([]byte(deep)); got != 0 {
		t.Errorf("depth 252: got %d, want 0", got)
	}
	huge := strings.Repeat("[", 100000)
	if got := jsonParse([]byte(huge)); got != 0 {
		t.Errorf("depth 100000: got %d, want 0", got)
	}
}

func TestJSONOutput(t *testing.T) {
	obj := []byte(`{"key": [1, 2, 3], "other": "value"}` + "\n")
	nd := []byte("{\"a\": 1}\n{\"a\": 2}\n{\"a\": 3}\n")
	tests := []struct {
		flags Flags
		data  []byte
		want  string
	}{
		{0, obj, "JSON text data"},
		{0, nd, "New Line Delimited JSON text data"},
		{MimeType, obj, "application/json"},
		{MimeType, nd, "application/x-ndjson"},
		{Mime, obj, "application/json; charset=us-ascii"},
	}
	for _, tc := range tests {
		if got := bufferAs(t, tc.flags, tc.data); got != tc.want {
			t.Errorf("flags %#x %q: got %q, want %q", tc.flags, tc.data, got, tc.want)
		}
	}
}
