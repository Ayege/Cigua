package app

import "testing"

func TestVisibleText(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"plain text\nsecond line", "plain text\nsecond line"},
		{"ig\u200Bnore", "ignore"},
		{"ig\uFE0Fnore", "ignore"},
		{"ig\U000E0101nore", "ignore"},
		{"ig\u202Dnore", "ignore"},
		{"a\U000E0041\U000E0042b", "ab"}, // tag text is dropped, not appended
		{"\uFF49\uFF47\uFF4E\uFF4F\uFF52\uFF45", "ignore"},
		{"line\u200B1\nline2", "line1\nline2"},
		{"\u2764\uFE0F", "\u2764"},
		{"\u0928\u094D\u200D\u0928", "\u0928\u094D\u200D\u0928"}, // a joiner inside Devanagari stays
	} {
		if got := VisibleText(c.in); got != c.want {
			t.Errorf("VisibleText(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
