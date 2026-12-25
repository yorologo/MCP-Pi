package registry

import "testing"

func TestParseFileByteLimit(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		value int
		valid bool
	}{
		{"1", 1, true}, {" 123 ", 123, true}, {"1024", 1024, true}, {"10485760", 10485760, true},
		{"0", 0, false}, {"-1", -1, false}, {"10485761", 10485761, false}, {"2147483647", 2147483647, false}, {"9999999999999999999999999999", 0, false}, {"bad", 0, false}, {"", 0, false},
	} {
		got, ok := ParseFileByteLimit(tc.raw)
		if ok != tc.valid || ok && got != tc.value {
			t.Errorf("%q got %d,%t", tc.raw, got, ok)
		}
	}
}
