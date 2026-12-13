package tui

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/client"
	"vpscontroller/internal/display"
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

// profilesState: profile list + enrollment wizard (shares EnrollProfile,
// The list switches the active profile and adds/edits/deletes
// profiles — reachable from the sidebar's Profiles entry.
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

	// List state: cursor over d.Profiles, delete confirm (Cancel-first).
	cursor      int
	deleteModal bool
	deleteSel   selectState
}

func (s *profilesState) view(m *model) string {
	if s.deleteModal {
		return m.dialog(s.deleteSel.inner())
	}
	out := ""
	if s.wizard {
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
		return panel("profiles — enroll", strings.TrimSuffix(out, "\n"), m.panelWidth(), 0)
	}
	if m.store == nil {
		out += dimStyle.Render("(vault locked)") + "\n"
		return panel("profiles", strings.TrimSuffix(out, "\n"), m.panelWidth(), 0)
	}
	d := m.store.Data()
	if len(d.Profiles) == 0 {
		out += dimStyle.Render("(no profiles — press a to enroll one)") + "\n"
		out += dimStyle.Render("Enrollment needs a client.enroll file from the server (vpsctld init).") + "\n"
	}
	innerW := m.panelWidth() - 4
	for i, p := range d.Profiles {
		active := p.Name == d.Settings.DefaultProfile || p.ID == d.Settings.DefaultProfile
		name := display.Text(p.Name)
		marker := "  "
		if active {
			marker = "★ "
		}
		rest := "  " + dimStyle.Render(orDash(display.Text(dialTarget(p, ""))))
		if active {
			rest += "  " + dimStyle.Render("(active)")
		}
		row := marker + name + rest
		if i == s.cursor {
			if innerW > 0 {
				row = selBar("▸ "+name+rest, innerW)
			} else {
				row = selStyle.Render("▸ "+name) + rest
			}
		}
		out += row + "\n"
	}
	out += "\n" + hintJoin(
		hint("↑/↓", "move"),
		hint("Enter", "switch"),
		hint("a", "add"),
		hint("e", "edit"),
		hint("d", "delete"),
		hint("Esc", "back"),
	)
	return panel("profiles", strings.TrimSuffix(out, "\n"), m.panelWidth(), 0)
}

func (m *model) updateProfiles(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	if m.profiles.deleteModal {
		return m.updateProfileDelete(km)
	}
	if !m.profiles.wizard {
		return m.updateProfileList(km)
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
		m.notice = "enrolling " + deviceName + "…"
		// Enrollment dials the server (up to enrollTimeout), so it runs as a
		// command off the UI goroutine and posts its outcome to the funnel.
		// Pushing a func tea.Msg VALUE into the funnel instead — the old
		// shape of this block — handed the tea loop a message no handler
		// knows: EnrollProfile never ran, the wizard closed, and the add
		// silently did nothing.
		ch := m.waiting
		return m, tea.Batch(func() tea.Msg {
			p, err := client.EnrollProfile(e, connPass, deviceName, connect)
			if err != nil {
				sendWaitTerminal(ch, errMsg{err})
				return nil
			}
			sendWaitTerminal(ch, profileAddedMsg{p})
			return nil
		}, m.awaitMsg())
	}
	return m, nil
}

type profileAddedMsg struct{ p vault.Profile }

// updateProfileList drives the profile list: move, switch (Enter), add,
// edit, delete.
func (m *model) updateProfileList(km tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.store == nil {
		return m, nil
	}
	n := len(m.store.Data().Profiles)
	switch km.Type {
	case tea.KeyUp:
		if m.profiles.cursor > 0 {
			m.profiles.cursor--
		}
		return m, nil
	case tea.KeyDown:
		if m.profiles.cursor < n-1 {
			m.profiles.cursor++
		}
		return m, nil
	case tea.KeyEnter:
		if m.profiles.cursor < n {
			p := m.store.Data().Profiles[m.profiles.cursor]
			m.selectProfile(p.ID)
			m.notice = "profile: " + p.Name
		}
		return m, nil
	}
	if km.Type != tea.KeyRunes || len(km.Runes) != 1 {
		return m, nil
	}
	switch km.Runes[0] {
	case 'a':
		m.profiles = profilesState{wizard: true, step: stepPath, pos: 1, total: 4, input: newInput("path", false)}
	case 'e':
		// Edit the highlighted profile — it becomes the active one, then
		// the Settings profile-field editor opens (shared, tested flow).
		if m.profiles.cursor < n {
			p := m.store.Data().Profiles[m.profiles.cursor]
			m.selectProfile(p.ID)
			labels := make([]string, len(profileFields))
			for i, f := range profileFields {
				labels[i] = f.label
			}
			m.settings = settingsState{step: settingsProfile, profile: newSelect("profile", labels...)}
			m.page = pageSettings
			m.contentFocused = true
		}
	case 'd':
		if n <= 1 {
			m.pageErr = "can't delete the last profile"
			return m, nil
		}
		if m.profiles.cursor < n {
			m.profiles.deleteModal = true
			m.profiles.deleteSel = newSelect("delete profile?",
				"Cancel", "Delete "+display.Text(m.store.Data().Profiles[m.profiles.cursor].Name))
			m.lastEsc = time.Time{} // opening a modal isn't a page step
		}
	}
	return m, nil
}

// updateProfileDelete drives the delete confirm (Cancel-first); Esc is
// handled by the page's back step, which closes the modal first.
func (m *model) updateProfileDelete(km tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.profiles.deleteSel.move(km) {
		return m, nil
	}
	if km.Type != tea.KeyEnter {
		return m, nil
	}
	m.profiles.deleteModal = false
	if strings.HasPrefix(m.profiles.deleteSel.chosen(), "Delete") {
		m.deleteProfileAt(m.profiles.cursor)
	}
	return m, nil
}

// deleteProfileAt removes profile i, refuses the last one, and re-points
// the active profile when the deleted one was active.
func (m *model) deleteProfileAt(i int) {
	if m.store == nil {
		return
	}
	d := m.store.Data()
	if i < 0 || i >= len(d.Profiles) || len(d.Profiles) <= 1 {
		m.pageErr = "can't delete the last profile"
		return
	}
	name := d.Profiles[i].Name
	wasActive := d.Profiles[i].Name == d.Settings.DefaultProfile ||
		d.Profiles[i].ID == d.Settings.DefaultProfile
	d.Profiles = slices.Delete(d.Profiles, i, i+1)
	if wasActive {
		d.Settings.DefaultProfile = d.Profiles[0].Name
	}
	d.Settings.UpdatedAt = nowUTC()
	if err := m.store.Save(); err != nil {
		m.pageErr = err.Error()
		return
	}
	if m.profiles.cursor >= len(d.Profiles) {
		m.profiles.cursor = len(d.Profiles) - 1
	}
	m.notice = "deleted " + name
}

// activeProfileIndex is the cursor position of the active profile (0 when
// none or unset).
func (m *model) activeProfileIndex() int {
	if m.store == nil {
		return 0
	}
	d := m.store.Data()
	for i, p := range d.Profiles {
		if p.Name == d.Settings.DefaultProfile || p.ID == d.Settings.DefaultProfile {
			return i
		}
	}
	return 0
}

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
	if m.page == pageProfiles {
		m.profiles.cursor = len(d.Profiles) - 1 // land on the new profile
	}
	return nil
}
