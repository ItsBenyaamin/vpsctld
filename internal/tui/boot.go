package tui

import (
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vpscontroller/internal/client"
	"vpscontroller/internal/netresolve"
	"vpscontroller/internal/vault"
)

// bootState is the password prompt / vault unlock page.
type bootState struct {
	input textinput.Model
	err   string
}

// view renders the full-screen unlock page: a framed panel centered on
// the screen with the password prompt tokenized.
func (s *bootState) view(w, h int) string {
	if w < 1 {
		w = 80
	}
	if h < 1 {
		h = 24
	}
	out := "vault password: " + s.input.View() + "\n"
	if s.err != "" {
		out += errStyle.Render(s.err) + "\n"
	}
	out += dimStyle.Render("Enter to unlock · Ctrl+C to quit")
	pw := w * 2 / 3
	if pw < 34 {
		pw = 34
	}
	if pw > 64 {
		pw = 64
	}
	if pw > w {
		pw = w
	}
	ph := 6
	box := panel("vpsctl — unlock vault", out, pw, ph)
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, box)
}

func (m *model) updateBoot(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.Type == tea.KeyEnter {
			pw := m.boot.input.Value()
			st, err := vault.Open(m.vaultPath, pw)
			if err != nil {
				m.boot.err = err.Error()
				m.boot.input.SetValue("")
				return m, nil
			}
			m.store = st
			if err := m.applyResolver(); err != nil {
				// A vault synced from a newer client (or hand-edited) must
				// not lock the UI out. Fall back to the proven defaults and
				// surface the problem; the user can fix it in Settings.
				_ = netresolve.Configure(netresolve.ConfigFrom("", "", "", "", ""))
				client.SetECHMode(client.ECHAuto)
				m.pageErr = "DNS settings invalid (" + err.Error() + "); using defaults"
			}
			m.boot.err = ""
			m.boot.input.SetValue("")
			m.page = pageHome
			return m, nil
		}
	}
	var cmd tea.Cmd
	m.boot.input, cmd = m.boot.input.Update(msg)
	return m, cmd
}
