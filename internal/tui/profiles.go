package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/client"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/vault"
)

// profilesState: list + enrollment wizard (shares EnrollProfile, plan T20).
type profilesState struct {
	wizard   bool
	step     int // 0 path, 1 fingerprint confirm, 2 conn pass, 3 device name
	input    textinput.Model
	e        *pki.EnrollFile
	err      string
	connPass string // stashed between step 2 and 3
}

func (s *profilesState) view() string {
	out := titleStyle.Render("profiles") + "\n\n"
	if !s.wizard {
		out += dimStyle.Render("a — add profile (enrollment wizard)") + "\n"
		out += dimStyle.Render("esc — back") + "\n"
		return paneStyle.Render(out)
	}
	out += "step " + fmt.Sprint(s.step+1) + "/4\n"
	switch s.step {
	case 0:
		out += "enrollment file path: " + s.input.View() + "\n"
	case 1:
		out += "CA fingerprint:     " + fmt.Sprintf("%x", pki.FingerprintHex(s.e.ServerVerifyCA)) + "\n"
		out += "Noise fingerprint:  " + fmt.Sprintf("%x", pki.FingerprintHex(s.e.ServerNoisePub)) + "\n"
		out += "fingerprints match the server's vpsctld init output? [y/N] " + s.input.View() + "\n"
	case 2:
		out += "connection passphrase: " + s.input.View() + "\n"
	case 3:
		out += "device name: " + s.input.View() + "\n"
	}
	if s.err != "" {
		out += errStyle.Render(s.err) + "\n"
	}
	return paneStyle.Render(out)
}

func (m *Model) updateProfiles(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	if !m.profiles.wizard {
		if km.Type == tea.KeyRunes && len(km.Runes) == 1 && km.Runes[0] == 'a' {
			m.profiles = profilesState{wizard: true, input: newInput("path", false)}
			return m, nil
		}
		return m, nil
	}
	if km.Type != tea.KeyEnter {
		var cmd tea.Cmd
		m.profiles.input, cmd = m.profiles.input.Update(km)
		return m, cmd
	}
	val := m.profiles.input.Value()
	m.profiles.input.SetValue("")
	switch m.profiles.step {
	case 0:
		e, err := pki.ReadEnrollFile(val)
		if err != nil {
			m.profiles.err = err.Error()
			return m, nil
		}
		m.profiles.e = e
		m.profiles.err = ""
		m.profiles.step = 1
		m.profiles.input = newInput("y/N", false)
	case 1:
		if strings.ToLower(strings.TrimSpace(val)) != "y" {
			m.profiles.err = "fingerprint not confirmed"
			return m, nil
		}
		m.profiles.err = ""
		m.profiles.step = 2
		m.profiles.input = newInput("passphrase", true)
	case 2:
		m.profiles.connPass = val
		m.profiles.err = ""
		m.profiles.step = 3
		m.profiles.input = newInput("device name", false)
	case 3:
		deviceName := strings.TrimSpace(val)
		if deviceName == "" {
			m.profiles.err = "device name required"
			return m, nil
		}
		connPass := m.profiles.connPass
		m.profiles.connPass = ""
		e := m.profiles.e
		m.profiles.err = ""
		m.profiles.wizard = false
		m.waiting <- func() tea.Msg {
			p, err := client.EnrollProfile(e, connPass, deviceName, "")
			if err != nil {
				return errMsg{err}
			}
			return profileAddedMsg{p}
		}
		return m, m.awaitMsg()
	}
	return m, nil
}

type profileAddedMsg struct{ p vault.Profile }

func (m *Model) applyProfileAdded(p vault.Profile) tea.Cmd {
	if m.store == nil {
		return nil
	}
	d := m.store.Data()
	d.Profiles = append(d.Profiles, p)
	if d.Settings.DefaultProfile == "" {
		d.Settings.DefaultProfile = p.Name
	}
	if err := m.store.Save(); err != nil {
		m.notice = err.Error()
		return nil
	}
	m.notice = "enrolled " + p.Name
	return nil
}
