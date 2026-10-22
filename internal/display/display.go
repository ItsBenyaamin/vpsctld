// Package display sanitizes peer-influenced text before it reaches a
// terminal UI. Control characters (including ESC and C1) are removed so a
// remote name or error string cannot inject terminal sequences or scramble
// the layout.
package display

import (
	"strings"
	"unicode"
)

// Text removes control characters and collapses tabs to spaces. Ordinary
// printable text, including Unicode, is unchanged.
func Text(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case unicode.IsControl(r):
			return -1
		default:
			return r
		}
	}, s)
}
