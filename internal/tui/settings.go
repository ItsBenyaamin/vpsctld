package tui

import (
	tea "github.com/charmbracelet/bubbletea"
)

func (m *Model) settingsView() string {
	d := m.store.Data()
	s := d.Settings
	p, has := m.selectedProfile()
	out := titleStyle.Render("settings") + "\n\n"
	proto := "none"
	if has {
		proto = p.Protocol
		out += "host: " + p.Host + "\n"
		out += "port: " + itoa(p.Port) + "\n"
		out += "udp_port: " + itoa(p.UDPPort) + "\n"
	} else {
		out += dimStyle.Render("(no profile — enroll one first)") + "\n"
	}
	// Always show the protocol field so the page is exercisable pre-enroll
	// (left/right is a no-op without a profile).
	out += "protocol: " + proto + "  (left/right)\n"
	out += "download_dir: " + orDash(s.DownloadDir) + "\n"
	out += "theme: " + orDash(s.Theme) + "  (stored, unused — plan T20 deviation)\n"
	out += "\n" + dimStyle.Render("esc back  changes save immediately")
	return paneStyle.Render(out)
}

func (m *Model) updateSettings(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	if km.Type != tea.KeyLeft && km.Type != tea.KeyRight {
		return m, nil
	}
	if m.store == nil {
		return m, nil
	}
	p, ok := m.selectedProfile()
	if !ok {
		return m, nil
	}
	dir := 1
	if km.Type == tea.KeyLeft {
		dir = -1
	}
	cur := 0
	for i, proto := range protocolOrder {
		if proto == p.Protocol {
			cur = i
			break
		}
	}
	p.Protocol = protocolOrder[(cur+dir+len(protocolOrder))%len(protocolOrder)]
	d := m.store.Data()
	for i := range d.Profiles {
		if d.Profiles[i].ID == p.ID {
			d.Profiles[i].Protocol = p.Protocol
			d.Profiles[i].UpdatedAt = nowUTC()
		}
	}
	d.Settings.UpdatedAt = nowUTC()
	_ = m.store.Save()
	return m, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
