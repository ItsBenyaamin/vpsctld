package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

// A joined dial error is several KB on one logical line; rendering it raw
// floods the pane (and splitTail keeps the whole blob, since it counts \n).
// wrapErr must fit it to the pane width without losing any of it.
func TestWrapErrFitsJoinedDialError(t *testing.T) {
	err := "all protocols unreachable: " +
		"tcp@203.0.113.7: dial tcp 203.0.113.7:8443: connect: connection refused; " +
		"wsn@example.com: wsn dial ws://example.com:80/ws: " +
		"failed to WebSocket dial: expected handshake response status code 101 but got 502; " +
		"grpc@203.0.113.7: dial tcp 203.0.113.7:8443: connect: connection refused"
	// Wide enough that no single token hard-splits: every wrap point is a
	// space, so rejoining the lines must reproduce the message EXACTLY.
	const width = 60
	if longest := longestWord(err); longest >= width {
		t.Fatalf("test setup: longest word is %d cells, must be < %d", longest, width)
	}

	got := wrapErr(err, width)
	for i, line := range strings.Split(got, "\n") {
		if w := lipgloss.Width(line); w > width {
			t.Errorf("line %d is %d cells, want <= %d: %q", i, w, width, line)
		}
	}
	if rejoined := strings.Join(strings.Split(got, "\n"), " "); rejoined != err {
		t.Errorf("wrapping lost or reordered text:\n got %q\nwant %q", rejoined, err)
	}
}

// Degenerate widths must not panic or eat the message, and a token wider
// than the pane is hard-split rather than allowed to overflow.
func TestWrapErrTinyWidthAndLongToken(t *testing.T) {
	for _, w := range []int{-5, 0, 3} {
		if got := wrapErr("short boom", w); got != "short boom" {
			t.Errorf("wrapErr(width=%d) = %q, want the message unchanged", w, got)
		}
	}
	const width = 10
	token := strings.Repeat("x", 90)
	got := wrapErr(token, width)
	for i, line := range strings.Split(got, "\n") {
		if lipgloss.Width(line) > width {
			t.Errorf("line %d overflows: %q", i, line)
		}
	}
	if strings.ReplaceAll(got, "\n", "") != token {
		t.Error("hard-splitting must not drop characters")
	}
}

func longestWord(s string) int {
	longest := 0
	for _, w := range strings.Fields(s) {
		if n := lipgloss.Width(w); n > longest {
			longest = n
		}
	}
	return longest
}
