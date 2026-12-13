package tui

import (
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/vault"
)

// Vault wizard steps: operation select, then linear prompts stacked under
// each other. Esc steps back one; Esc at step 0 exits to the sidebar.
const (
	vaultOp = iota // Export / Import select
	vaultPath
	vaultPass
	vaultConfirm // export only
)

// vaultState: linear export/import flow — operation select, then path and
// passphrase prompts. Completed steps stay visible above the live input.
type vaultState struct {
	step  int
	opSel selectState
	input textinput.Model
	op    string // "export" / "import"
	path  string
	pass  string
	err   string
}

func (s *vaultState) view(m *model) string {
	if s.step == vaultOp {
		return m.dialog(s.opSel.inner())
	}
	out := ""
	// Stacked completed steps under the operation choice.
	out += dimStyle.Render("operation: "+s.op) + "\n"
	if s.op == "Change password" {
		if s.step > vaultPass {
			out += dimStyle.Render("new passphrase: ••••••••") + "\n"
			out += "\n"
			out += "confirm new passphrase:\n"
			out += s.input.View() + "\n"
		} else {
			out += "\n"
			out += "new passphrase:\n"
			out += s.input.View() + "\n"
		}
		if s.err != "" {
			out += "\n" + errStyle.Render(s.err) + "\n"
		}
		out += "\n" + hintJoin(hint("Enter", "next"), hint("Esc", "back"))
		return panel("vault", strings.TrimSuffix(out, "\n"), m.panelWidth(), 0)
	}
	if s.step > vaultPath {
		out += dimStyle.Render("path: "+s.path) + "\n"
	} else {
		out += "\n"
		out += "path:\n"
		out += s.input.View() + "\n"
		if sugg := m.pathSuggestLine(); sugg != "" {
			out += sugg + "\n"
		}
	}
	if s.step > vaultPass {
		// Confirm step (export): show masked pass, live confirm input.
		out += dimStyle.Render("passphrase: ••••••••") + "\n"
		out += "\n"
		out += "confirm passphrase:\n"
		out += s.input.View() + "\n"
	} else if s.step == vaultPass {
		out += "\n"
		out += "passphrase:\n"
		out += s.input.View() + "\n"
	}
	if s.err != "" {
		out += "\n" + errStyle.Render(s.err) + "\n"
	}
	hints := []string{hint("Enter", "next"), hint("Esc", "back")}
	if m.pathInput() != nil {
		hints = append(hints, hint("Tab", "complete"))
	}
	out += "\n" + hintJoin(hints...)
	return panel("vault", strings.TrimSuffix(out, "\n"), m.panelWidth(), 0)
}

// beginVault resets the wizard to the operation select.
func (m *model) beginVault() {
	m.vaultPage = vaultState{
		step:  vaultOp,
		opSel: newSelect("operation", "Export", "Import", "Change password"),
	}
}

type vaultIODoneMsg struct{ err error }

func (m *model) updateVault(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case vaultIODoneMsg:
		if msg.err != nil {
			m.vaultPage.err = msg.err.Error()
		} else {
			if m.vaultPage.op == "Change password" {
				m.notice = "vault password changed"
			} else {
				m.notice = "vault io complete"
			}
			m.beginVault()
		}
		return m, nil
	case tea.KeyMsg:
		if m.vaultPage.step == vaultOp {
			if m.vaultPage.opSel.move(msg) {
				return m, nil
			}
			if msg.Type == tea.KeyEnter {
				m.vaultPage.op = m.vaultPage.opSel.chosen()
				m.vaultPage.err = ""
				if m.vaultPage.op == "Change password" {
					m.vaultPage.step = vaultPass
					m.vaultPage.input = newInput("new passphrase", true)
					return m, nil
				}
				m.vaultPage.step = vaultPath
				m.vaultPage.input = newInput("path", false)
				return m, nil
			}
			return m, nil
		}
		switch msg.Type {
		case tea.KeyEnter:
			return m.vaultEnter()
		}
		var cmd tea.Cmd
		m.vaultPage.input, cmd = m.vaultPage.input.Update(msg)
		return m, cmd
	}
	return m, nil
}

// vaultBack steps the wizard back one; false = at operation select (exit).
func (m *model) vaultBack() bool {
	switch m.vaultPage.step {
	case vaultPath:
		m.vaultPage.step = vaultOp
		return true
	case vaultPass:
		if m.vaultPage.op == "Change password" {
			m.vaultPage.step = vaultOp
			return true
		}
		m.vaultPage.step = vaultPath
		m.vaultPage.input = newInput("path", false)
		m.vaultPage.input.SetValue(m.vaultPage.path)
		return true
	case vaultConfirm:
		m.vaultPage.step = vaultPass
		m.vaultPage.input = newInput("passphrase", true)
		return true
	}
	return false
}

func (m *model) vaultEnter() (tea.Model, tea.Cmd) {
	val := m.vaultPage.input.Value()
	switch m.vaultPage.step {
	case vaultPath:
		if val == "" {
			return m, nil
		}
		m.vaultPage.path = expandHome(val)
		m.vaultPage.input.SetValue("")
		m.vaultPage.step = vaultPass
		m.vaultPage.input = newInput("passphrase", true)
	case vaultPass:
		if val == "" {
			return m, nil
		}
		m.vaultPage.pass = val
		m.vaultPage.input.SetValue("")
		if m.vaultPage.op == "Import" {
			return m.runVaultIO()
		}
		// Export and Change password confirm the passphrase.
		m.vaultPage.step = vaultConfirm
		m.vaultPage.input = newInput("confirm", true)
		return m, nil
	case vaultConfirm:
		if val != m.vaultPage.pass {
			m.vaultPage.err = "passphrases do not match"
			m.vaultPage.step = vaultPass
			m.vaultPage.input = newInput("passphrase", true)
			return m, nil
		}
		m.vaultPage.err = ""
		return m.runVaultIO()
	}
	return m, nil
}

func (m *model) runVaultIO() (tea.Model, tea.Cmd) {
	m.vaultPage.err = ""
	path, pass, op := m.vaultPage.path, m.vaultPage.pass, m.vaultPage.op
	if m.store == nil {
		return m, nil
	}
	if op == "Change password" {
		return m, func() tea.Msg {
			return vaultIODoneMsg{m.store.ChangePassword(pass)}
		}
	}
	if op == "Export" {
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
	}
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
