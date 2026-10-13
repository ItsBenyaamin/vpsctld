package tui

import (
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

// settingsState: download_dir is the one editable setting (protocol and
// theme are gone — protocol is chosen per invocation at shell/run time).
type settingsState struct {
	input textinput.Model
}

func (m *Model) settingsView() string {
	p, has := m.selectedProfile()
	out := titleStyle.Render("settings") + "\n\n"
	if has {
		out += "profile: " + p.Name + "\n"
		out += "host: " + p.Host + "\n"
		out += "ip: " + orDash(p.IP) + "\n"
		out += "port: " + itoa(p.Port) + "\n"
		out += "udp_port: " + itoa(p.UDPPort) + "\n\n"
	} else {
		out += dimStyle.Render("(no profile — enroll one first)") + "\n\n"
	}
	out += "download_dir: " + m.settings.input.View() + "\n"
	out += "\n" + dimStyle.Render("enter save  esc back")
	return paneStyle.Render(out)
}

func (m *Model) updateSettings(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.store == nil {
		return m, nil
	}
	if km, ok := msg.(tea.KeyMsg); ok && km.Type == tea.KeyEnter {
		d := m.store.Data()
		d.Settings.DownloadDir = m.settings.input.Value()
		d.Settings.UpdatedAt = nowUTC()
		_ = m.store.Save()
		m.notice = "settings saved"
		m.settings.input.Blur()
		m.page = pageHome
		return m, nil
	}
	var cmd tea.Cmd
	m.settings.input, cmd = m.settings.input.Update(msg)
	return m, cmd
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
