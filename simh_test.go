package magic

import (
	"encoding/binary"
	"testing"
)

// simhTape builds a SIMH tape image from records; a nil record is a
// tapemark.
func simhTape(recs ...[]byte) []byte {
	var out []byte
	for _, r := range recs {
		if r == nil {
			out = binary.LittleEndian.AppendUint32(out, 0)
			continue
		}
		out = binary.LittleEndian.AppendUint32(out, uint32(len(r)))
		out = append(out, r...)
		if len(r)&1 != 0 {
			out = append(out, 0)
		}
		out = binary.LittleEndian.AppendUint32(out, uint32(len(r)))
	}
	return out
}

func TestSIMHParse(t *testing.T) {
	eom := []byte{0xff, 0xff, 0xff, 0xff}
	tests := []struct {
		name string
		in   []byte
		want bool
	}{
		{"records", simhTape([]byte("record one"), []byte("odd"), nil, nil), true},
		{"eom", append(simhTape([]byte("abcd"), nil), eom...), true},
		{"tapemarks only", simhTape(nil, nil, nil), false},
		{"no data", []byte{1, 2, 3}, false},
		{"length mismatch", []byte{4, 0, 0, 0, 'a', 'b', 'c', 'd', 5, 0, 0, 0}, false},
		{"reserved bits", []byte{4, 0, 0, 0x01, 'a', 'b', 'c', 'd', 4, 0, 0, 0x01}, false},
		{"eom first", eom, false},
		{"truncated record", []byte{8, 0, 0, 0, 'a', 'b'}, false},
	}
	for _, tc := range tests {
		if got := simhParse(tc.in); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSIMHOutput(t *testing.T) {
	data := simhTape([]byte{0x80, 0x81, 0x82, 0x83, 0x84, 0x85}, nil, []byte{0x90, 0x91}, nil, nil)
	if got := bufferAs(t, 0, data); got != "SIMH tape data" {
		t.Errorf("got %q, want %q", got, "SIMH tape data")
	}
	if got := bufferAs(t, MimeType, data); got != "application/SIMH-tape-data" {
		t.Errorf("mime: got %q", got)
	}
}
