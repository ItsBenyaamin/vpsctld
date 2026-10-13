package tui

import (
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vpscontroller/internal/vault"
)

// bootState is the password prompt / vault unlock page (spec §6.4).
type bootState struct {
	input textinput.Model
	err   string
}

// view renders the full-screen unlock page: no border, full width/height.
func (s *bootState) view(w, h int) string {
	if w < 1 {
		w = 80
	}
	if h < 1 {
		h = 24
	}
	out := titleStyle.Render("vpsctl") + "\n\n"
	out += "vault password: " + s.input.View() + "\n"
	if s.err != "" {
		out += errStyle.Render(s.err) + "\n"
	}
	return lipgloss.NewStyle().Width(w).Height(h).Padding(2, 3).Render(out)
}

func (m *Model) updateBoot(msg tea.Msg) (tea.Model, tea.Cmd) {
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
			m.pass = pw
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
