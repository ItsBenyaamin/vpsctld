package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vpscontroller/internal/display"
)

// selectState is a vertical selectable list (up/down/enter) shared by the
// dial dialog, Files direction, Vault operation, and similar prompts.
// danger marks one option as destructive so it is rendered in the error (red)
// style — used by the folder-upload replace prompt.
type selectState struct {
	title   string
	options []string
	cursor  int
	danger  int
}

func newSelect(title string, options ...string) selectState {
	return selectState{title: title, options: options, danger: -1}
}

// inner renders the box content (title, options, hints); the caller wraps
// it in m.dialog(.) to center it as a bordered modal.
func (s selectState) inner() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render(s.title) + "\n\n")
	// Rows are padded to the widest option so the modal keeps a stable
	// width and the selection bar spans the full row. The ▸ marker +
	// selBg bar carry the selection (never color alone).
	rowW := 0
	for _, opt := range s.options {
		rowW = max(rowW, lipgloss.Width(display.Text(opt))+2)
	}
	for i, opt := range s.options {
		opt = display.Text(opt)
		switch {
		case i == s.danger && i == s.cursor:
			b.WriteString(quitSelStyle.Render(padRight("▸ "+opt, rowW)) + "\n")
		case i == s.danger:
			b.WriteString(padRight("  "+quitStyle.Render(opt), rowW) + "\n")
		case i == s.cursor:
			b.WriteString(selBar("▸ "+opt, rowW) + "\n")
		default:
			b.WriteString(padRight("  "+opt, rowW) + "\n")
		}
	}
	b.WriteString("\n" + hintJoin(hint("↑/↓", "move"), hint("Enter", "select"), hint("Esc", "back")))
	return b.String()
}

// move handles up/down. Reports whether the key was consumed.
func (s *selectState) move(msg tea.KeyMsg) bool {
	switch msg.Type {
	case tea.KeyUp:
		if s.cursor > 0 {
			s.cursor--
		}
		return true
	case tea.KeyDown:
		if s.cursor < len(s.options)-1 {
			s.cursor++
		}
		return true
	}
	return false
}

// chosen returns the selected option ("" if empty list).
func (s selectState) chosen() string {
	if s.cursor < 0 || s.cursor >= len(s.options) {
		return ""
	}
	return s.options[s.cursor]
}

// protoOptions is the per-invocation protocol menu: auto first, then the
// transports. One list for shell and run — the REPL runs commands through
// client.Run (no PTY), so http works for both.
func protoOptions() []string {
	return []string{"auto", "tcp", "ws", "grpc", "wsn", "http"}
}

// hintJoin joins styled key hints with a double space.
func hintJoin(parts ...string) string {
	return strings.Join(parts, "  ")
}
