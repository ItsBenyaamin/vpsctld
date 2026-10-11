package client

import (
	"bytes"
	"testing"
)

// TestOSCFilterStripsPrivateModeCSI: remote output must never toggle the
// operator's terminal modes (M-2). ESC [ ? … h/l sequences are swallowed
// whole; ordinary CSI (colors, cursor movement) still passes through.
func TestOSCFilterStripsPrivateModeCSI(t *testing.T) {
	f := NewOSCFilter()
	cases := []struct {
		in, want string
	}{
		// bracketed-paste enable/disable — dropped whole
		{"a\x1b[?2004h b\x1b[?2004l c", "a b c"},
		// alt-screen / cursor-keys / origin / autowrap toggles
		{"\x1b[?1049h\x1b[?1h\x1b[?7l", ""},
		// multi-mode one sequence
		{"x\x1b[?1000;1002;1006h y", "x y"},
		// ordinary CSI passes: color + cursor move
		{"\x1b[31mred\x1b[0m\x1b[2;5H", "\x1b[31mred\x1b[0m\x1b[2;5H"},
		// OSC 52 clipboard write still dropped
		{"keep\x1b]52;c;aGVsbG8=\x07drop", "keepdrop"},
		// OSC 2 title rewrite dropped
		{"t\x1b]0;evil title\x07t", "tt"},
		// OSC 8 hyperlink dropped
		{"h\x1b]8;;http://evil\x07click\x1b]8;;\x07h", "hclickh"},
	}

	for _, tc := range cases {
		got := string(f([]byte(tc.in)))
		if got != tc.want {
			t.Errorf("filter(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Split-across-chunks persistence: a private-mode sequence cut in half.
	f2 := NewOSCFilter()
	got := string(f2([]byte("A\x1b[?2004"))) + string(f2([]byte("hB")))
	if got != "AB" {
		t.Errorf("private-mode CSI split across chunks = %q, want %q", got, "AB")
	}

	// An abort mid-sequence (bare ESC) resyncs on the ESC, dropping only
	// the incomplete toggle.
	f3 := NewOSCFilter()
	got = string(f3([]byte("A\x1b[?2004\x1b[31mblue")))
	if got != "A\x1b[31mblue" {
		t.Errorf("aborted private-mode CSI = %q, want %q", got, "A\x1b[31mblue")
	}
}

// TestOSCFilterPassthroughHonest ensures honest output is not mangled.
func TestOSCFilterPassthroughHonest(t *testing.T) {
	f := NewOSCFilter()
	in := []byte("uptime: 3 days\nload: 0.1 0.2 0.3\nplain ascii output\n")
	if got := f(in); !bytes.Equal(got, in) {
		t.Errorf("honest output mangled: %q → %q", in, got)
	}
}
