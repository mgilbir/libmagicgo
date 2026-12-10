package magic

import (
	"strings"
	"testing"
)

func TestCSVParse(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"a,b,c\n1,2,3\n", true},
		{"a,b\n1,2\n3,4", true},
		{"a,b,c\n1,2\n", false},
		{"a\nb\n", false},
		{"a,b\n", false},
		{`"x,y",b` + "\n" + `"1,2",3` + "\n", true},
		{`"he said ""hi"", ok",b` + "\n1,2\n", true},
		{"\"multi\nline\",b\n1,2\n", true},
		{`"unterminated,b` + "\n1,2\n", false},
	}
	for _, tc := range tests {
		if got := csvParse([]byte(tc.in)); got != tc.want {
			t.Errorf("csvParse(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	// After csvLines lines the decision is made; it needs more than one
	// separator per line.
	many := strings.Repeat("a,b,c\n", 20) + "x\n"
	if !csvParse([]byte(many)) {
		t.Errorf("csvParse(many lines) = false, want true")
	}
	two := strings.Repeat("a,b\n", 20)
	if csvParse([]byte(two)) {
		t.Errorf("csvParse(2 columns, 20 lines) = true, want false")
	}
}

func TestCSVOutput(t *testing.T) {
	data := []byte("name,age,city\nalice,30,paris\nbob,25,rome\n")
	tests := []struct {
		flags Flags
		want  string
	}{
		{0, "CSV ASCII text"},
		{MimeType, "text/csv"},
		{Mime, "text/csv; charset=us-ascii"},
	}
	for _, tc := range tests {
		if got := bufferAs(t, tc.flags, data); got != tc.want {
			t.Errorf("flags %#x: got %q, want %q", tc.flags, got, tc.want)
		}
	}
	// Without an encoding name (upstream NULL code), and only for text.
	ms := &matchState{}
	if r := ms.isCSV(data, true, ""); r != 1 || string(ms.out) != "CSV text" {
		t.Errorf("no code: got %d %q, want 1 %q", r, ms.out, "CSV text")
	}
	ms = &matchState{}
	if r := ms.isCSV(data, false, "ASCII"); r != 0 {
		t.Errorf("not text: got %d, want 0", r)
	}
}
