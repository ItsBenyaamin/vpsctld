package display

import "testing"

func TestTextStripsTerminalControls(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", "plain"},
		{"a\tb", "a b"},
		{"evil\x1b[31mred", "evil[31mred"},
		{"title\x1b]0;pwn\x07", "title]0;pwn"},
		{"c1\u009b31mred", "c131mred"},
		{"line\r\nnext", "linenext"},
		{"café", "café"},
	}
	for _, tc := range cases {
		if got := Text(tc.in); got != tc.want {
			t.Errorf("Text(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
