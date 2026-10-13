package tui

import (
	tea "github.com/charmbracelet/bubbletea"
)

// homeState is the root menu; digits 1–8 are shortcuts (plan T20 test).
type homeState struct {
	cursor int
}

func (s homeState) view(m *Model) string {
	out := titleStyle.Render("home") + "\n\n"
	for i, item := range homeItems {
		line := "  " + item
		if i == s.cursor {
			line = selStyle.Render("> " + item)
		}
		out += line + "\n"
	}
	if n := len(m.store.Data().Profiles); n > 0 {
		out += "\n" + dimStyle.Render("profile: "+profileLabel(m)+"  (left/right to cycle)")
	}
	return paneStyle.Render(out)
}

func profileLabel(m *Model) string {
	if p, ok := m.selectedProfile(); ok {
		return p.Name
	}
	return "(none)"
}

func (m *Model) updateHome(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	switch km.Type {
	case tea.KeyUp:
		if m.home.cursor > 0 {
			m.home.cursor--
		}
		return m, nil
	case tea.KeyDown:
		if m.home.cursor < len(homeItems)-1 {
			m.home.cursor++
		}
		return m, nil
	case tea.KeyLeft:
		m.cycleProfile(-1)
		return m, nil
	case tea.KeyRight:
		m.cycleProfile(1)
		return m, nil
	case tea.KeyEnter:
		return m.activateHome(homeItems[m.home.cursor])
	}
	// Digit shortcuts 1–8.
	if km.Type == tea.KeyRunes && len(km.Runes) == 1 && km.Runes[0] >= '1' && km.Runes[0] <= '8' {
		idx := int(km.Runes[0] - '1')
		m.home.cursor = idx
		return m.activateHome(homeItems[idx])
	}
	return m, nil
}

func (m *Model) cycleProfile(dir int) {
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
	_ = m.store.Save()
}

func (m *Model) activateHome(item string) (tea.Model, tea.Cmd) {
	switch item {
	case "New Shell":
		if _, ok := m.selectedProfile(); !ok {
			m.notice = "no profile — enroll one first"
			return m, nil
		}
		m.view = sessionViewState{mode: svShell, rec: newTranscriptRecorder()}
		m.page = pageSessionView
		return m, m.view.startShell(m)
	case "New Run":
		if _, ok := m.selectedProfile(); !ok {
			m.notice = "no profile — enroll one first"
			return m, nil
		}
		m.view = sessionViewState{mode: svRun, rec: newTranscriptRecorder()}
		m.page = pageSessionView
		return m, nil
	case "Files":
		m.page = pageFiles
		return m, nil
	case "Sessions":
		m.sessions.filter = ""
		m.sessions.filtering = false
		m.page = pageSessions
		return m, nil
	case "Sync":
		m.page = pageSync
		return m, nil
	case "Vault":
		m.page = pageVault
		return m, nil
	case "Settings":
		dir := ""
		if m.store != nil {
			dir = m.store.Data().Settings.DownloadDir
		}
		m.settings.input = newInput("download dir", false)
		m.settings.input.SetValue(dir)
		m.settings.input.Focus()
		m.page = pageSettings
		return m, nil
	case "Quit":
		m.closeStore()
		return m, tea.Quit
	}
	return m, nil
}
