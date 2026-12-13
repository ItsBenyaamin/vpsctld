package tui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"vpscontroller/internal/display"
)

// homeView is the btop-style dashboard: Connection, Profiles, Activity
// and Hints panels. At ≥80 content columns the panels form a 2×2 grid;
// below that they stack vertically (height-bounded to the pane).
func (m *model) homeView() string {
	cols, rows := m.paneSize()
	if m.width < 1 {
		return strings.Join([]string{
			m.homeConnectionPanel(), m.homeProfilesPanel(), m.homeActivityPanel(), m.homeHintsPanel(),
		}, "\n")
	}
	if cols < 80 {
		// Stacked: each panel natural height. On overflow the Hints
		// panel (least critical) drops first rather than clipping
		// mid-panel; anything still too tall is line-clipped to rows.
		parts := []string{
			m.homeConnectionPanel(), m.homeProfilesPanel(), m.homeActivityPanel(), m.homeHintsPanel(),
		}
		joined := strings.Join(parts, "\n")
		if lipgloss.Height(joined) > rows {
			joined = strings.Join(parts[:3], "\n")
		}
		lines := strings.Split(joined, "\n")
		if len(lines) > rows {
			lines = lines[:rows]
		}
		return strings.Join(lines, "\n")
	}
	leftW := (cols - 1) / 2
	rightW := cols - 1 - leftW
	topH := (rows - 1) / 2
	if topH < 6 {
		topH = 6
	}
	botH := rows - 1 - topH
	if botH < 6 {
		botH = 6
	}
	top := lipgloss.JoinHorizontal(lipgloss.Top,
		m.homeConnectionPanelSized(leftW, topH), m.homeProfilesPanelSized(rightW, topH))
	bot := lipgloss.JoinHorizontal(lipgloss.Top,
		m.homeActivityPanelSized(leftW, botH), m.homeHintsPanelSized(rightW, botH))
	return top + "\n" + bot
}

func (m *model) homeConnectionPanel() string { return m.homeConnectionPanelSized(m.panelWidth(), 0) }
func (m *model) homeProfilesPanel() string   { return m.homeProfilesPanelSized(m.panelWidth(), 0) }
func (m *model) homeActivityPanel() string   { return m.homeActivityPanelSized(m.panelWidth(), 0) }
func (m *model) homeHintsPanel() string      { return m.homeHintsPanelSized(m.panelWidth(), 0) }

func (m *model) homeConnectionPanelSized(w, h int) string {
	var b strings.Builder
	p, ok := m.selectedProfile()
	if !ok || m.store == nil {
		b.WriteString(kvRow("Profile", "(none)"))
		b.WriteString("\n" + dimStyle.Render("Enroll one: Profiles (7), then a."))
		return panel("Connection", b.String(), w, h)
	}
	proto := p.PinnedProto()
	if proto == "" {
		proto = "auto ladder"
	}
	transport := "direct"
	if p.ReverseProxy {
		transport = "reverse proxy · " + p.WSPathOrDefault()
	}
	if pin := p.DialPin(); pin != "" {
		transport = "dial pin " + pin
	}
	b.WriteString(kvRow("Profile", display.Text(p.Name)) + "\n")
	b.WriteString(kvRow("Host", orDash(display.Text(p.Host))) + "\n")
	b.WriteString(kvRow("IP", orDash(p.IP)) + "\n")
	port := "-"
	if p.Port != 0 {
		port = strconv.Itoa(p.Port)
	}
	b.WriteString(kvRow("Port", port) + "\n")
	b.WriteString(kvRow("Protocol", proto) + "\n")
	b.WriteString(kvRow("Transport", transport))
	return panel("Connection", b.String(), w, h)
}

func (m *model) homeProfilesPanelSized(w, h int) string {
	var b strings.Builder
	if m.store == nil {
		b.WriteString(dimStyle.Render("(vault locked)"))
		return panel("Profiles", b.String(), w, h)
	}
	d := m.store.Data()
	if len(d.Profiles) == 0 {
		b.WriteString(dimStyle.Render("(no profiles — press 7, then a to enroll one)"))
		return panel("Profiles", b.String(), w, h)
	}
	innerH := 0
	if h > 0 {
		innerH = h - 2
	}
	shown := len(d.Profiles)
	if innerH > 0 && shown > innerH-1 && innerH >= 2 {
		shown = innerH - 1
	}
	for i := 0; i < shown; i++ {
		p := d.Profiles[i]
		active := p.Name == d.Settings.DefaultProfile || p.ID == d.Settings.DefaultProfile
		marker := "  "
		name := display.Text(p.Name)
		rest := "  " + dimStyle.Render(orDash(display.Text(dialTarget(p, ""))))
		if active {
			marker = "★ "
			rest += "  " + dimStyle.Render("(active)")
			b.WriteString(okStyle.Render(marker+name) + rest + "\n")
		} else {
			b.WriteString(marker + name + rest + "\n")
		}
	}
	if shown < len(d.Profiles) {
		b.WriteString(dimStyle.Render(fmt.Sprintf("… +%d more", len(d.Profiles)-shown)))
	}
	return panel("Profiles", strings.TrimSuffix(b.String(), "\n"), w, h)
}

func (m *model) homeActivityPanelSized(w, h int) string {
	var b strings.Builder
	if m.store == nil {
		b.WriteString(kvRow("Vault", "locked"))
		return panel("Activity", b.String(), w, h)
	}
	d := m.store.Data()
	cmds := 0
	for _, c := range d.Commands {
		if !c.Deleted {
			cmds++
		}
	}
	b.WriteString(kvRow("Vault", "unlocked") + "\n")
	b.WriteString(kvRow("Profiles", strconv.Itoa(len(d.Profiles))) + "\n")
	b.WriteString(kvRow("Commands", strconv.Itoa(cmds)) + "\n")
	dl := d.Settings.DownloadDir
	if dl == "" {
		dl = "-"
	}
	b.WriteString(kvRow("Downloads", display.Text(dl)) + "\n")
	b.WriteString(kvRow("DNS", fmt.Sprintf("%s · ECH %s", orDefault(d.Settings.DNSMode, "auto"), orDefault(d.Settings.ECH, "auto"))))
	if m.lastMode != "" {
		b.WriteString("\n" + kvRow("Last", fmt.Sprintf("%s · %s", m.lastMode, orDash(m.lastTransport))) + "\n")
		b.WriteString(kvRow("Bytes", humanBytes(m.lastBytes)) + "\n")
		b.WriteString(kvRow("Duration", m.lastDuration.Round(100*1000000).String()))
		if len(m.activityBytes) > 0 {
			innerW := 18
			if w > 0 {
				innerW = max(8, w-16)
			}
			b.WriteString("\n" + labelStyle.Render(fmt.Sprintf("%-10s", "Output")) + " " + sparkline64(m.activityBytes, innerW))
		}
	}
	return panel("Activity", b.String(), w, h)
}

func (m *model) homeHintsPanelSized(w, h int) string {
	b := strings.Join([]string{
		hint("1–8", "sidebar pages"),
		hint("Ctrl+B", "toggle sidebar"),
		hint("↑↓ Enter", "select / open"),
		hint("←/→", "switch profile"),
		hint("Esc", "back / home"),
		hint("Ctrl+P", "saved commands (run)"),
	}, "\n")
	return panel("Hints", b, w, h)
}

func (m *model) cycleProfile(dir int) {
	if m.store == nil {
		return
	}
	d := m.store.Data()
	if len(d.Profiles) == 0 {
		return
	}
	cur := 0
	for i, p := range d.Profiles {
		if p.Name == d.Settings.DefaultProfile || p.ID == d.Settings.DefaultProfile {
			cur = i
			break
		}
	}
	cur = (cur + dir + len(d.Profiles)) % len(d.Profiles)
	d.Settings.DefaultProfile = d.Profiles[cur].Name
	d.Settings.UpdatedAt = nowUTC()
	m.saveStore()
}

// selectProfile switches the selected profile by ID or name — a continued
// session reconnects against its own profile.
func (m *model) selectProfile(id string) {
	if m.store == nil || id == "" {
		return
	}
	d := m.store.Data()
	for _, p := range d.Profiles {
		if p.ID == id || p.Name == id {
			if d.Settings.DefaultProfile != p.Name {
				d.Settings.DefaultProfile = p.Name
				d.Settings.UpdatedAt = nowUTC()
				m.saveStore()
			}
			return
		}
	}
}
