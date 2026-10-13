package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

// selectState is a vertical selectable list (up/down/enter) shared by the
// dial dialog, Files direction, Vault operation, and similar prompts.
type selectState struct {
	title   string
	options []string
	cursor  int
}

func newSelect(title string, options ...string) selectState {
	return selectState{title: title, options: options}
}

func (s selectState) view() string {
	out := titleStyle.Render(s.title) + "\n\n"
	for i, opt := range s.options {
		if i == s.cursor {
			out += selStyle.Render("> "+opt) + "\n"
		} else {
			out += "  " + opt + "\n"
		}
	}
	out += "\n" + hintJoin(hint("↑/↓", "move"), hint("Enter", "select"))
	return out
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
// transports. Shell excludes http (one-shot, no PTY).
func protoOptions(forShell bool) []string {
	if forShell {
		return []string{"auto", "tcp", "ws", "grpc", "wsn", "udp"}
	}
	return []string{"auto", "tcp", "ws", "grpc", "wsn", "http", "udp"}
}

// keyToBytes maps a bubbletea KeyMsg to the bytes a PTY expects. Returns
// nil for keys we handle elsewhere (or don't forward).
func keyToBytes(msg tea.KeyMsg) []byte {
	switch msg.Type {
	case tea.KeyEnter:
		return []byte{'\r'}
	case tea.KeyBackspace:
		return []byte{0x7f}
	case tea.KeyTab:
		return []byte{'\t'}
	case tea.KeyEsc:
		return []byte{0x1b}
	case tea.KeySpace:
		return []byte{' '}
	case tea.KeyUp:
		return []byte("\x1b[A")
	case tea.KeyDown:
		return []byte("\x1b[B")
	case tea.KeyRight:
		return []byte("\x1b[C")
	case tea.KeyLeft:
		return []byte("\x1b[D")
	case tea.KeyRunes:
		return []byte(string(msg.Runes))
	case tea.KeyDelete:
		return []byte("\x1b[3~")
	case tea.KeyHome:
		return []byte("\x1b[H")
	case tea.KeyEnd:
		return []byte("\x1b[F")
	case tea.KeyPgUp:
		return []byte("\x1b[5~")
	case tea.KeyPgDown:
		return []byte("\x1b[6~")
	}
	// Control bytes: KeyType for Ctrl+A..Z is the control byte itself
	// (Ctrl+C = 3 is handled by the quit path before we get here).
	if msg.Type >= tea.KeyCtrlA && msg.Type <= tea.KeyCtrlZ {
		return []byte{byte(msg.Type)}
	}
	return nil
}

// hintJoin joins styled key hints with a double space.
func hintJoin(parts ...string) string {
	return strings.Join(parts, "  ")
}
