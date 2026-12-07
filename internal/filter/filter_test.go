package filter

import "testing"

func TestParse(t *testing.T) {
	r, err := Parse("[100, 200-210, 0x10]", 65535)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint64{16, 100, 200, 205, 210} {
		if !r.Contains(v) {
			t.Errorf("Contains(%d) = false", v)
		}
	}
	for _, v := range []uint64{0, 101, 199, 211} {
		if r.Contains(v) {
			t.Errorf("Contains(%d) = true", v)
		}
	}
	if !r.Overlaps(95, 100) || r.Overlaps(101, 199) || !r.Overlaps(150, 250) {
		t.Errorf("Overlaps wrong")
	}
}

func TestParseEmptyMatchesAll(t *testing.T) {
	for _, s := range []string{"", "  ", "[]"} {
		r, err := Parse(s, 10)
		if err != nil || r.Active() || !r.Contains(12345) || !r.Overlaps(1, 2) {
			t.Errorf("Parse(%q) = %v, %v", s, r, err)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, s := range []string{"abc", "10-5", "256", "1-300", "-5"} {
		if _, err := Parse(s, 255); err == nil {
			t.Errorf("Parse(%q) accepted", s)
		}
	}
}
