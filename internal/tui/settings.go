package tui

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/client"
	"vpscontroller/internal/config"
	"vpscontroller/internal/display"
	"vpscontroller/internal/netresolve"
	"vpscontroller/internal/vault"
)

const (
	settingsMenu = iota
	settingsProfile
	settingsField
	settingsDownload
	settingsDNS
	settingsDNSField
)

// settingsState is a small modal router: menu → profile fields / DNS fields /
// download directory. Profile editing only touches dial-side fields; Host is
// the certificate identity and stays read-only.
type settingsState struct {
	step    int
	menu    selectState
	profile selectState
	field   int
	input   textinput.Model
	err     string

	dns       selectState
	dnsField  int
	dnsResult string
}

type profileField struct {
	label  string
	toggle bool
}

// dnsField is one row in the DNS / DoH editor. Cycle rows rotate through
// values in place; text rows open the shared input modal.
type dnsField struct {
	label string
	cycle []string
}

var dnsFields = []dnsField{
	{label: "Mode", cycle: []string{"auto", "doh", "system"}},
	{label: "DoH URL"},
	{label: "TLS server name"},
	{label: "Host header"},
	{label: "Bootstrap"},
	{label: "ECH", cycle: []string{"auto", "on", "off"}},
}

// testDNSIndex is the row after the editable fields.
func testDNSIndex() int { return len(dnsFields) }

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
		menu: newSelect("settings", "Profile", "DNS / DoH", "Download directory", "Vault", "Close"),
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
	case settingsDNSField:
		s.step = settingsDNS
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
	case settingsDNS:
		return m.dialogScaled(m.dnsInner())
	case settingsDNSField:
		return m.dialogScaled(m.inputInner("edit " + dnsFields[m.settings.dnsField].label))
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
		return kvRow(label, display.Text(value)) + "\n"
	}
	out += row("Name", p.Name)
	out += labelStyle.Render(fmt.Sprintf("%-10s", "Host")) + " " + valueStyle.Render(display.Text(orDash(p.Host))) + "  " + dimStyle.Render("(cert identity)") + "\n"
	out += row("Serial", orDash(p.AuthorizedSerial))
	out += "\n"
	var b strings.Builder
	for i, e := range profileFields {
		value := display.Text(editValue(p, i))
		line := fmt.Sprintf("%-14s%s", e.label, value)
		if i == m.settings.profile.cursor {
			b.WriteString(selBar("▸ "+line, 48) + "\n")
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

// dnsInner renders the DNS / DoH editor: current effective values, the
// editable rows, and the last test result.
func (m *model) dnsInner() string {
	s := m.store.Data().Settings
	out := titleStyle.Render("DNS / DoH") + "\n\n"
	var b strings.Builder
	for i, f := range dnsFields {
		value := display.Text(editDNSValue(s, i))
		line := fmt.Sprintf("%-18s%s", f.label, value)
		if i == m.settings.dns.cursor {
			b.WriteString(selBar("▸ "+line, 64) + "\n")
		} else {
			b.WriteString("  " + labelStyle.Render(fmt.Sprintf("%-18s", f.label)) + valueStyle.Render(value) + "\n")
		}
	}
	test := "Test resolution"
	if m.settings.dns.cursor == testDNSIndex() {
		b.WriteString(selBar("▸ "+test, 64) + "\n")
	} else {
		b.WriteString("  " + test + "\n")
	}
	out += b.String()
	if m.settings.dnsResult != "" {
		out += "\n" + dimStyle.Render(display.Text(m.settings.dnsResult)) + "\n"
	}
	out += "\n" + hintJoin(hint("↑/↓", "move"), hint("Enter", "edit"), hint("Esc", "back"))
	return out
}

// editDNSValue is what the row displays: the stored choice when set, else
// the built-in default that will actually be used.
func editDNSValue(s vault.Settings, i int) string {
	switch i {
	case 0:
		return orDefault(s.DNSMode, "auto")
	case 1:
		return orDefault(s.DoHURL, netresolve.DefaultURL)
	case 2:
		return orDefault(s.DoHServerName, "(auto)")
	case 3:
		return orDefault(s.DoHHost, "(auto)")
	case 4:
		return orDefault(s.DoHBootstrap, "(auto)")
	case 5:
		return orDefault(s.ECH, "auto")
	}
	return ""
}

// storedDNSValue is what the input starts with; empty means "use default".
func storedDNSValue(s vault.Settings, i int) string {
	switch i {
	case 1:
		return s.DoHURL
	case 2:
		return s.DoHServerName
	case 3:
		return s.DoHHost
	case 4:
		return s.DoHBootstrap
	}
	return ""
}

// cycleDNSField rotates a mode row (DNS mode, ECH) and persists it.
func (m *model) cycleDNSField(i int) error {
	d := m.store.Data()
	candidate := d.Settings
	switch i {
	case 0:
		candidate.DNSMode = nextChoice(orDefault(candidate.DNSMode, "auto"), dnsFields[0].cycle)
	case 5:
		candidate.ECH = nextChoice(orDefault(candidate.ECH, "auto"), dnsFields[5].cycle)
	default:
		return nil
	}
	candidate.UpdatedAt = nowUTC()
	if err := netresolve.Validate(client.ResolverConfig(candidate, "", "", "", "", "")); err != nil {
		return err
	}
	d.Settings = candidate
	if err := m.store.Save(); err != nil {
		return err
	}
	if err := m.applyResolver(); err != nil {
		return err
	}
	m.notice = "DNS settings saved"
	return nil
}

// saveDNSField validates and stores one text row. Empty clears the override
// and returns to the resolver's derived default.
func (m *model) saveDNSField(i int, raw string) error {
	v := strings.TrimSpace(raw)
	d := m.store.Data()
	candidate := d.Settings
	switch i {
	case 1:
		candidate.DoHURL = v
	case 2:
		candidate.DoHServerName = v
	case 3:
		candidate.DoHHost = v
	case 4:
		candidate.DoHBootstrap = v
	default:
		return nil
	}
	candidate.UpdatedAt = nowUTC()
	if err := netresolve.Validate(client.ResolverConfig(candidate, "", "", "", "", "")); err != nil {
		return err
	}
	d.Settings = candidate
	if err := m.store.Save(); err != nil {
		return err
	}
	if err := m.applyResolver(); err != nil {
		return err
	}
	m.notice = "DNS settings saved"
	return nil
}

// applyResolver installs the vault's DNS/ECH settings for this process.
func (m *model) applyResolver() error {
	if m.store == nil {
		return nil
	}
	s := m.store.Data().Settings
	if err := netresolve.Configure(client.ResolverConfig(s, "", "", "", "", "")); err != nil {
		return err
	}
	mode, err := client.ParseECH(s.ECH)
	if err != nil {
		return err
	}
	client.SetECHMode(mode)
	return nil
}

type dnsTestMsg struct {
	name string
	rec  netresolve.Record
	err  error
}

// testDNS queries the selected profile's identity (or example.com when no
// profile exists) through the saved settings.
func (m *model) testDNS() tea.Cmd {
	name := "example.com"
	if p, ok := m.selectedProfile(); ok && p.IdentityHost() != "" {
		name = p.IdentityHost()
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		rec, err := netresolve.Lookup(ctx, name)
		return dnsTestMsg{name: name, rec: rec, err: err}
	}
}

func formatDNSResult(msg dnsTestMsg) string {
	if msg.err != nil {
		return "test failed for " + msg.name + ": " + msg.err.Error()
	}
	ips := make([]string, 0, len(msg.rec.IPv4))
	for _, ip := range msg.rec.IPv4 {
		ips = append(ips, ip.String())
	}
	text := strings.Join(ips, ", ")
	if text == "" {
		text = "no IPv4 address"
	}
	return fmt.Sprintf("%s → %s | ECH %d B | %s", msg.name, text, len(msg.rec.ECH), msg.rec.Source)
}

func nextChoice(current string, options []string) string {
	if len(options) == 0 {
		return current
	}
	for i, option := range options {
		if option == current {
			return options[(i+1)%len(options)]
		}
	}
	return options[0]
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (m *model) updateSettings(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.store == nil {
		return m, nil
	}
	km, isKey := msg.(tea.KeyMsg)
	s := &m.settings
	if tm, ok := msg.(dnsTestMsg); ok {
		s.dnsResult = formatDNSResult(tm)
		return m, nil
	}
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
		case "DNS / DoH":
			labels := make([]string, 0, len(dnsFields)+1)
			for _, f := range dnsFields {
				labels = append(labels, f.label)
			}
			labels = append(labels, "Test resolution")
			s.dns = newSelect("dns", labels...)
			s.dnsResult = ""
			s.step = settingsDNS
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

	case settingsDNS:
		if !isKey {
			return m, nil
		}
		if s.dns.move(km) {
			return m, nil
		}
		if km.Type != tea.KeyEnter {
			return m, nil
		}
		i := s.dns.cursor
		if i == testDNSIndex() {
			s.dnsResult = "testing…"
			return m, m.testDNS()
		}
		if i < 0 || i >= len(dnsFields) {
			return m, nil
		}
		if dnsFields[i].cycle != nil {
			if err := m.cycleDNSField(i); err != nil {
				s.err = err.Error()
				return m, nil
			}
			s.err = ""
			return m, nil
		}
		s.dnsField = i
		s.err = ""
		s.input = newInput(dnsFields[i].label+" (blank = default)", false)
		s.input.SetValue(storedDNSValue(m.store.Data().Settings, i))
		s.step = settingsDNSField
		return m, nil

	case settingsDNSField:
		if isKey && km.Type == tea.KeyEnter {
			if err := m.saveDNSField(s.dnsField, s.input.Value()); err != nil {
				s.err = err.Error()
				return m, nil
			}
			s.step = settingsDNS
			s.err = ""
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
			if err := m.store.Save(); err != nil {
				m.pageErr = "vault save failed: " + err.Error()
				return
			}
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
