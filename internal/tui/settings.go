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
		out += "ip: " + orDash(p.IP) + "\n"
		out += "connect: " + p.Connect + "  (left/right, this session only)\n"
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
	// left/right cycles the protocol and the connect target together. The
	// connect pin picks which of the profile's two addresses a command dials
	// first ("domain" = prefer the reverse-proxied name, "ip" = the direct
	// address, "" = the per-profile default). Connect is deliberately not
	// persisted (vault.Profile marks it json:"-") so this only touches the
	// live model — the pin dies with the session, matching the CLI's
	// per-invocation --connect.
	cur := 0
	for i, proto := range protocolOrder {
		if proto == p.Protocol {
			cur = i
			break
		}
	}
	newProto := protocolOrder[(cur+dir+len(protocolOrder))%len(protocolOrder)]
	newConnect := nextConnect(p.Connect, dir)
	d := m.store.Data()
	for i := range d.Profiles {
		if d.Profiles[i].ID == p.ID {
			// The protocol is durable, so it is written through to the vault.
			// The connect pin is not (see above), so it only touches the live
			// model and is left out of Save.
			d.Profiles[i].Protocol = newProto
			d.Profiles[i].Connect = newConnect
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

// connectOrder is the dial-preference cycle shown in settings: the default
// (empty) hands the choice back to dialTargets, which prefers the domain
// when the server is reverse-proxied and the IP otherwise.
var connectOrder = []string{"", "domain", "ip"}

// nextConnect steps one place around the connect cycle. dir is +1 or -1.
func nextConnect(cur string, dir int) string {
	i := 0
	for j, c := range connectOrder {
		if c == cur {
			i = j
			break
		}
	}
	return connectOrder[(i+dir+len(connectOrder))%len(connectOrder)]
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
