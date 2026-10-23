// Package clihelp renders the plain-text usage bodies with the shared
// terminal palette. It degrades to the input unchanged when stdout is not a
// terminal.
package clihelp

import (
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

var (
	head = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	flag = lipgloss.NewStyle().Foreground(lipgloss.Color("39"))
	code = lipgloss.NewStyle().Foreground(lipgloss.Color("78"))
)

// Render styles s, treating exactly the given all-caps lines as headings and
// bolding the first word of each indented block.
func Render(s string, headings ...string) string {
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		return s
	}
	set := make(map[string]bool, len(headings))
	for _, h := range headings {
		set[h] = true
	}
	var b strings.Builder
	for _, line := range strings.SplitAfter(s, "\n") {
		trimmed := strings.TrimRight(line, "\n")
		switch {
		case set[trimmed]:
			b.WriteString(head.Render(trimmed) + "\n")
		case strings.HasPrefix(line, "  "):
			body := strings.TrimRight(line[2:], "\n")
			nl := "\n"
			if !strings.HasSuffix(line, "\n") {
				nl = ""
			}
			word, rest, found := strings.Cut(body, " ")
			if found {
				b.WriteString("  " + flag.Render(word) + " " + rest + nl)
			} else {
				b.WriteString("  " + code.Render(body) + nl)
			}
		default:
			b.WriteString(line)
		}
	}
	return b.String()
}
