package tui

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/client"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/vault"
)

// Wizard steps, in order. The dial-address step only appears when the enroll
// file carries BOTH a domain and a distinct IP. The passphrase step comes
// right after the path: it decrypts the file, and doubles as the connection
// passphrase used to enroll, so it is asked exactly once.
const (
	stepPath = iota
	stepPass
	stepDial
	stepFingerprint
	stepDevice
)

// profilesState: list + enrollment wizard (shares EnrollProfile, plan T20).
type profilesState struct {
	wizard     bool
	step       int
	pos, total int // display counter: "step pos/total"
	input      textinput.Model
	e          *pki.EnrollFile
	err        string
	path       string // enrollment file path, stashed between stepPath and stepPass
	connPass   string // stashed between stepPass and stepDevice
	connect    string // chosen dial address: "domain"/"ip"/""
}

func (s *profilesState) view() string {
	out := titleStyle.Render("profiles") + "\n\n"
	if !s.wizard {
		out += "  " + hint("a", "add profile (enrollment wizard)") + "\n"
		out += "  " + hint("Esc", "back") + "\n"
		return out
	}
	out += "step " + strconv.Itoa(s.pos) + "/" + strconv.Itoa(s.total) + "\n"
	switch s.step {
	case stepPath:
		out += "enrollment file path: " + s.input.View() + "\n"
	case stepPass:
		out += "connection passphrase (decrypts the enrollment file): " + s.input.View() + "\n"
	case stepDial:
		out += "domain: " + s.e.Host + "  ip: " + s.e.IP + "\n"
		out += "the domain may resolve elsewhere before DNS/nginx are ready\n"
		out += "which address should setup dial? [d]omain / [i]p: " + s.input.View() + "\n"
	case stepFingerprint:
		out += "CA fingerprint:     " + pki.FingerprintHex(s.e.ServerVerifyCA) + "\n"
		out += "Noise fingerprint:  " + pki.FingerprintHex(s.e.ServerNoisePub) + "\n"
		out += "fingerprints match the server's vpsctld init output? [y/N] " + s.input.View() + "\n"
	case stepDevice:
		out += "device name: " + s.input.View() + "\n"
	}
	if s.err != "" {
		out += errStyle.Render(s.err) + "\n"
	}
	return out
}

func (m *model) updateProfiles(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	if !m.profiles.wizard {
		if km.Type == tea.KeyRunes && len(km.Runes) == 1 && km.Runes[0] == 'a' {
			m.profiles = profilesState{wizard: true, step: stepPath, pos: 1, total: 4, input: newInput("path", false)}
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
	case stepPath:
		m.profiles.path = val
		m.profiles.err = ""
		m.profiles.step = stepPass
		m.profiles.pos = 2
		m.profiles.input = newInput("passphrase", true)
	case stepPass:
		e, err := pki.ReadEnrollFile(m.profiles.path, val)
		if err != nil {
			m.profiles.err = err.Error()
			return m, nil
		}
		m.profiles.e = e
		m.profiles.connPass = val
		m.profiles.err = ""
		// Both addresses enrolled and no pin: ask which one to dial —
		// same rule as `vpsctl setup`, same reason (assume nothing).
		if e.Host != "" && e.IP != "" && e.Host != e.IP {
			m.profiles.step = stepDial
			m.profiles.total = 5
			m.profiles.pos = 3
			m.profiles.input = newInput("d/i", false)
			return m, nil
		}
		m.profiles.step = stepFingerprint
		m.profiles.pos = 3
		m.profiles.input = newInput("y/N", false)
	case stepDial:
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "d", "domain":
			m.profiles.connect = "domain"
		case "i", "ip":
			m.profiles.connect = "ip"
		default:
			m.profiles.err = "answer d (domain) or i (ip)"
			return m, nil
		}
		m.profiles.err = ""
		m.profiles.step = stepFingerprint
		m.profiles.pos = 4
		m.profiles.input = newInput("y/N", false)
	case stepFingerprint:
		if strings.ToLower(strings.TrimSpace(val)) != "y" {
			m.profiles.err = "fingerprint not confirmed"
			return m, nil
		}
		m.profiles.err = ""
		m.profiles.step = stepDevice
		m.profiles.pos = m.profiles.total
		m.profiles.input = newInput("device name", false)
	case stepDevice:
		deviceName := strings.TrimSpace(val)
		if deviceName == "" {
			m.profiles.err = "device name required"
			return m, nil
		}
		connPass := m.profiles.connPass
		m.profiles.connPass = ""
		e := m.profiles.e
		connect := m.profiles.connect
		m.profiles.err = ""
		m.profiles.wizard = false
		m.waiting <- func() tea.Msg {
			p, err := client.EnrollProfile(e, connPass, deviceName, connect)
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

func (m *model) applyProfileAdded(p vault.Profile) tea.Cmd {
	if m.store == nil {
		return nil
	}
	d := m.store.Data()
	d.Profiles = append(d.Profiles, p)
	if d.Settings.DefaultProfile == "" {
		d.Settings.DefaultProfile = p.Name
	}
	if err := m.store.Save(); err != nil {
		m.pageErr = err.Error()
		return nil
	}
	m.notice = "enrolled " + p.Name
	return nil
}
