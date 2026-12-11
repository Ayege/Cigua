package keyfile

import "testing"

func TestTrimDropsASCIIWhiteSpaceOnly(t *testing.T) {
	for in, want := range map[string]string{
		"key\n":               "key",
		" \t\r\n\v\fkey \r\n": "key",
		" key ":               " key ",
		"key\u0085\n":         "key\u0085",
		"  key  ":             "  key  ",
		"k e y":               "k e y",
		"":                    "",
	} {
		if got := string(Trim([]byte(in))); got != want {
			t.Errorf("Trim(%q) = %q, want %q", in, got, want)
		}
	}
}
