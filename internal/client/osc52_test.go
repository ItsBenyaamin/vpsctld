package client

import (
	"bytes"
	"testing"
)

// TestOSCFilterStripsPrivateModeCSI: remote output must never toggle the
// operator's terminal modes (M-2). ESC [ ? … h/l sequences are swallowed
// whole; ordinary CSI (colors, cursor movement) still passes through.
func TestOSCFilterStripsPrivateModeCSI(t *testing.T) {
	f := (&oscFilter{}).filter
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
		// DCS / APC / PM / SOS strings dropped whole
		{"a\x1bP+q544e\x1b\\b", "ab"},
		{"a\x1b_Gi=1;AAAA\x1b\\b", "ab"},
		{"a\x1b^private\x1b\\b", "ab"},
		{"a\x1bXstart\x1b\\b", "ab"},
		// 8-bit C1 forms cannot bypass the filter
		{"a\u009d0;title\u009cb", "ab"},
		{"a\u0090dcs\u009cb", "ab"},
		{"a\u009b?1049hb", "ab"},
		{"a\u009b31mred", "a\x1b[31mred"},
	}

	for _, tc := range cases {
		got := string(f([]byte(tc.in)))
		if got != tc.want {
			t.Errorf("filter(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Split-across-chunks persistence: a private-mode sequence cut in half.
	f2 := (&oscFilter{}).filter
	got := string(f2([]byte("A\x1b[?2004"))) + string(f2([]byte("hB")))
	if got != "AB" {
		t.Errorf("private-mode CSI split across chunks = %q, want %q", got, "AB")
	}

	// An abort mid-sequence (bare ESC) resyncs on the ESC, dropping only
	// the incomplete toggle.
	f3 := (&oscFilter{}).filter
	got = string(f3([]byte("A\x1b[?2004\x1b[31mblue")))
	if got != "A\x1b[31mblue" {
		t.Errorf("aborted private-mode CSI = %q, want %q", got, "A\x1b[31mblue")
	}
}

// TestOSCFilterPassthroughHonest ensures honest output is not mangled.
func TestOSCFilterPassthroughHonest(t *testing.T) {
	f := (&oscFilter{}).filter
	in := []byte("uptime: 3 days\nload: 0.1 0.2 0.3\nplain ascii output\n")
	if got := f(in); !bytes.Equal(got, in) {
		t.Errorf("honest output mangled: %q → %q", in, got)
	}
}

// TestTUIFilterStripsControlKeepsSGR: the TUI-embedded shell must strip
// every CSI except SGR color so the remote can't corrupt bubbletea's
// alt-screen. Cursor moves, alt-screen toggles, erase, and private modes
// are all swallowed; colors pass through.
func TestTUIFilterStripsControlKeepsSGR(t *testing.T) {
	f := NewTUIFilter()
	cases := []struct {
		in, want string
	}{
		// SGR color passes
		{"\x1b[31mred\x1b[0m", "\x1b[31mred\x1b[0m"},
		// cursor move stripped
		{"before\x1b[2;5Hafter", "beforeafter"},
		// cursor up/down stripped
		{"a\x1b[Ab\x1b[Bc", "abc"},
		// erase display stripped
		{"a\x1b[2Jb", "ab"},
		// alt-screen toggle stripped
		{"a\x1b[?1049hb\x1b[?1049l", "ab"},
		// bracketed paste stripped
		{"a\x1b[?2004hb\x1b[?2004l", "ab"},
		// OSC stripped
		{"a\x1b]0;title\x07b", "ab"},
		// plain text untouched
		{"hello world\n", "hello world\n"},
		// multi-param SGR passes
		{"\x1b[1;32;40mgreen\x1b[0m", "\x1b[1;32;40mgreen\x1b[0m"},
		// carriage returns stripped (line-based pane render)
		{"line1\r\nline2\r\n", "line1\nline2\n"},
	}
	for _, tc := range cases {
		got := string(f([]byte(tc.in)))
		if got != tc.want {
			t.Errorf("tuiFilter(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Split across chunks: cursor-move sequence cut mid-way.
	f2 := NewTUIFilter()
	got := string(f2([]byte("A\x1b[2;"))) + string(f2([]byte("5HB")))
	if got != "AB" {
		t.Errorf("cursor-move split across chunks = %q, want %q", got, "AB")
	}

	// Split SGR across chunks still emits intact.
	f3 := NewTUIFilter()
	got = string(f3([]byte("x\x1b[3"))) + string(f3([]byte("1my")))
	if got != "x\x1b[31my" {
		t.Errorf("SGR split across chunks = %q, want %q", got, "x\x1b[31my")
	}
}
