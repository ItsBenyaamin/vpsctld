package tui

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/client"
	"vpscontroller/internal/config"
	"vpscontroller/internal/display"
	"vpscontroller/internal/vault"
)

const (
	settingsMenu = iota
	settingsProfile
	settingsField
	settingsDownload
)

// settingsState is a small modal router: menu → profile fields / download
// directory. Profile editing only touches dial-side fields; Host is the
// certificate identity and stays read-only.
type settingsState struct {
	step    int
	menu    selectState
	profile selectState
	field   int
	input   textinput.Model
	err     string
}

type profileField struct {
	label  string
	toggle bool
}

// profileFields is the editable set in display order. Keys match the
// vault.Profile fields handled by editValue/saveField.
var profileFields = []profileField{
	{label: "IP"},
	{label: "Port"},
	{label: "Reverse proxy", toggle: true},
	{label: "WS path"},
	{label: "Dial host"},
}

func (m *model) beginSettings() {
	m.settings = settingsState{
		step: settingsMenu,
		menu: newSelect("settings", "Profile", "Download directory", "Vault", "Close"),
	}
}

// settingsBack is the esc step-back inside Settings; false exits to Home.
func (m *model) settingsBack() bool {
	s := &m.settings
	s.err = ""
	switch s.step {
	case settingsMenu:
		return false
	case settingsField:
		s.step = settingsProfile
	default:
		s.step = settingsMenu
	}
	return true
}

func (m *model) settingsView() string {
	switch m.settings.step {
	case settingsMenu:
		return m.dialog(m.settings.menu.inner())
	case settingsField:
		return m.dialog(m.inputInner("edit " + profileFields[m.settings.field].label))
	case settingsDownload:
		return m.dialogScaled(m.inputInner("download directory"))
	default:
		return m.dialog(m.profileInner())
	}
}

func (m *model) inputInner(title string) string {
	out := titleStyle.Render(title) + "\n\n"
	out += m.settings.input.View() + "\n"
	if s := m.pathSuggestLine(); s != "" {
		out += s + "\n"
	}
	if m.settings.err != "" {
		out += "\n" + errStyle.Render(m.settings.err) + "\n"
	}
	hints := []string{hint("Enter", "save"), hint("Esc", "cancel")}
	if m.pathInput() != nil {
		hints = append(hints, hint("Tab", "complete"))
	}
	out += "\n" + hintJoin(hints...)
	return out
}

func (m *model) profileInner() string {
	p, ok := m.selectedProfile()
	out := titleStyle.Render("profile") + "\n\n"
	if !ok {
		out += dimStyle.Render("(no profile — enroll one first)") + "\n"
		out += "\n" + hintJoin(hint("Esc", "back"))
		return out
	}
	row := func(label, value string) string {
		return labelStyle.Render(fmt.Sprintf("%-14s", label)) + valueStyle.Render(display.Text(value)) + "\n"
	}
	out += row("Name", p.Name)
	out += row("Host", orDash(p.Host)+"  "+dimStyle.Render("(cert identity)"))
	out += row("Serial", orDash(p.AuthorizedSerial))
	out += "\n"
	var b strings.Builder
	for i, e := range profileFields {
		value := display.Text(editValue(p, i))
		line := fmt.Sprintf("%-14s%s", e.label, value)
		if i == m.settings.profile.cursor {
			b.WriteString(selStyle.Render("> "+line) + "\n")
		} else {
			b.WriteString("  " + labelStyle.Render(fmt.Sprintf("%-14s", e.label)) + valueStyle.Render(value) + "\n")
		}
	}
	out += b.String()
	if m.settings.err != "" {
		out += "\n" + errStyle.Render(m.settings.err) + "\n"
	}
	out += "\n" + hintJoin(hint("↑/↓", "move"), hint("Enter", "edit"), hint("Esc", "back"))
	return out
}

// editValue renders field i of p (index-aligned with profileFields).
func editValue(p vault.Profile, i int) string {
	switch i {
	case 0:
		return orDash(p.IP)
	case 1:
		return strconv.Itoa(p.Port)
	case 2:
		return strconv.FormatBool(p.ReverseProxy)
	case 3:
		return p.WSPathOrDefault()
	case 4:
		return orDash(p.DialHostOverride)
	}
	return ""
}

func (m *model) updateSettings(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.store == nil {
		return m, nil
	}
	km, isKey := msg.(tea.KeyMsg)
	s := &m.settings
	switch s.step {
	case settingsMenu:
		if !isKey {
			return m, nil
		}
		if s.menu.move(km) {
			return m, nil
		}
		if km.Type != tea.KeyEnter {
			return m, nil
		}
		s.err = ""
		switch s.menu.chosen() {
		case "Profile":
			labels := make([]string, len(profileFields))
			for i, e := range profileFields {
				labels[i] = e.label
			}
			s.profile = newSelect("profile", labels...)
			s.step = settingsProfile
		case "Download directory":
			s.input = newInput("download dir", false)
			s.input.SetValue(m.store.Data().Settings.DownloadDir)
			s.step = settingsDownload
		case "Vault":
			m.beginVault()
			m.settingsReturn = true
			m.page = pageVault
			m.contentFocused = true
		case "Close":
			m.goHome()
		}
		return m, nil

	case settingsProfile:
		if !isKey {
			return m, nil
		}
		if s.profile.move(km) {
			return m, nil
		}
		if km.Type != tea.KeyEnter {
			return m, nil
		}
		i := s.profile.cursor
		if i < 0 || i >= len(profileFields) {
			return m, nil
		}
		if profileFields[i].toggle {
			m.toggleProfileBool(i)
			return m, nil
		}
		p, ok := m.selectedProfile()
		if !ok {
			return m, nil
		}
		s.field = i
		s.err = ""
		s.input = newInput(profileFields[i].label, false)
		s.input.SetValue(editValue(p, i))
		s.step = settingsField
		return m, nil

	case settingsField:
		if isKey && km.Type == tea.KeyEnter {
			if err := m.saveField(s.field, s.input.Value()); err != nil {
				s.err = err.Error()
				return m, nil
			}
			s.step = settingsProfile
			s.err = ""
			m.notice = "profile saved"
			return m, nil
		}
		var cmd tea.Cmd
		s.input, cmd = s.input.Update(msg)
		return m, cmd

	case settingsDownload:
		if isKey && km.Type == tea.KeyEnter {
			d := m.store.Data()
			d.Settings.DownloadDir = expandHome(s.input.Value())
			d.Settings.UpdatedAt = nowUTC()
			if err := m.store.Save(); err != nil {
				s.err = err.Error()
				return m, nil
			}
			s.step = settingsMenu
			s.err = ""
			m.notice = "settings saved"
			return m, nil
		}
		var cmd tea.Cmd
		s.input, cmd = s.input.Update(msg)
		return m, cmd
	}
	return m, nil
}

// saveField validates and stores one editable profile field.
func (m *model) saveField(i int, raw string) error {
	p, ok := m.selectedProfile()
	if !ok {
		return fmt.Errorf("no profile")
	}
	v := strings.TrimSpace(raw)
	d := m.store.Data()
	idx := -1
	for j := range d.Profiles {
		if d.Profiles[j].ID == p.ID {
			idx = j
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("profile not found")
	}
	pr := &d.Profiles[idx]
	switch i {
	case 0:
		if v != "" && net.ParseIP(v) == nil {
			return fmt.Errorf("%q is not a valid IP address", v)
		}
		pr.IP = v
	case 1:
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("port must be 1-65535")
		}
		pr.Port = n
	case 3:
		if err := config.ValidateWSPath(v); err != nil {
			return err
		}
		pr.WSPath = v
	case 4:
		d, err := client.NormalizeDialHost(v)
		if err != nil {
			return err
		}
		if err := client.ValidateDialHost(d); err != nil {
			return err
		}
		pr.DialHostOverride = d
	}
	pr.UpdatedAt = nowUTC()
	return m.store.Save()
}

func (m *model) toggleProfileBool(i int) {
	p, ok := m.selectedProfile()
	if !ok || i < 0 || i >= len(profileFields) || !profileFields[i].toggle {
		return
	}
	d := m.store.Data()
	for j := range d.Profiles {
		if d.Profiles[j].ID == p.ID {
			d.Profiles[j].ReverseProxy = !d.Profiles[j].ReverseProxy
			d.Profiles[j].UpdatedAt = nowUTC()
			_ = m.store.Save()
			m.notice = "profile saved"
			return
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
