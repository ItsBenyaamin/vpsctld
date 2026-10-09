package tui

import (
	"os"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/vault"
)

// vaultState: export/import the sealed vault blob (plan T20).
type vaultState struct {
	step  int // 0 menu, 1 export path, 2 export pass, 3 export confirm, 4 import path, 5 import pass
	input textinput.Model
	path  string
	pass  string
	err   string
}

func (s *vaultState) view() string {
	out := titleStyle.Render("vault") + "\n\n"
	switch s.step {
	case 0:
		out += "e — export sealed vault\ni — import vault (replaces current)\n"
	case 1:
		out += "export path: " + s.input.View() + "\n"
	case 2:
		out += "export passphrase: " + s.input.View() + "\n"
	case 3:
		out += "confirm export passphrase: " + s.input.View() + "\n"
	case 4:
		out += "import path: " + s.input.View() + "\n"
	case 5:
		out += "import passphrase: " + s.input.View() + "\n"
	}
	if s.err != "" {
		out += errStyle.Render(s.err) + "\n"
	}
	return paneStyle.Render(out)
}

type vaultIODoneMsg struct{ err error }

func (m *Model) updateVault(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case vaultIODoneMsg:
		if msg.err != nil {
			m.vaultPage.err = msg.err.Error()
		} else {
			m.notice = "vault io complete"
			m.vaultPage.step = 0
			m.vaultPage.path, m.vaultPage.pass = "", ""
		}
		return m, nil
	case tea.KeyMsg:
		switch msg.Type {
		case tea.KeyEnter:
			return m.vaultEnter()
		case tea.KeyRunes:
			if m.vaultPage.step == 0 {
				switch msg.Runes[0] {
				case 'e':
					m.vaultPage.step = 1
					m.vaultPage.input = newInput("path", false)
					return m, nil
				case 'i':
					m.vaultPage.step = 4
					m.vaultPage.input = newInput("path", false)
					return m, nil
				}
			}
			var cmd tea.Cmd
			m.vaultPage.input, cmd = m.vaultPage.input.Update(msg)
			return m, cmd
		}
		var cmd tea.Cmd
		m.vaultPage.input, cmd = m.vaultPage.input.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *Model) vaultEnter() (tea.Model, tea.Cmd) {
	val := m.vaultPage.input.Value()
	m.vaultPage.input.SetValue("")
	switch m.vaultPage.step {
	case 1:
		if val == "" {
			return m, nil
		}
		m.vaultPage.path = val
		m.vaultPage.step = 2
		m.vaultPage.input = newInput("passphrase", true)
	case 2:
		m.vaultPage.pass = val
		m.vaultPage.step = 3
		m.vaultPage.input = newInput("confirm", true)
	case 3:
		if val != m.vaultPage.pass {
			m.vaultPage.err = "passphrases do not match"
			m.vaultPage.step = 2
			m.vaultPage.input = newInput("passphrase", true)
			return m, nil
		}
		m.vaultPage.err = ""
		path, pass := m.vaultPage.path, m.vaultPage.pass
		data := *m.store.Data()
		return m, func() tea.Msg {
			blob, err := vault.Export(data, pass)
			if err != nil {
				return vaultIODoneMsg{err}
			}
			if err := os.WriteFile(path, blob, 0o600); err != nil {
				return vaultIODoneMsg{err}
			}
			return vaultIODoneMsg{nil}
		}
	case 4:
		if val == "" {
			return m, nil
		}
		m.vaultPage.path = val
		m.vaultPage.step = 5
		m.vaultPage.input = newInput("passphrase", true)
	case 5:
		m.vaultPage.err = ""
		path, pass := m.vaultPage.path, val
		return m, func() tea.Msg {
			blob, err := os.ReadFile(path)
			if err != nil {
				return vaultIODoneMsg{err}
			}
			data, err := vault.Import(blob, pass)
			if err != nil {
				return vaultIODoneMsg{err}
			}
			*m.store.Data() = *data
			if err := m.store.Save(); err != nil {
				return vaultIODoneMsg{err}
			}
			return vaultIODoneMsg{nil}
		}
	}
	return m, nil
}
