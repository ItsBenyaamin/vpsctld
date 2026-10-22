package tui

// homeArt is the one thing the home page shows — the menu lives in the
// sidebar.
const homeArt = `██╗   ██╗██████╗ ███████╗ ██████╗████████╗██╗
██║   ██║██╔══██╗██╔════╝██╔════╝╚══██╔══╝██║
██║   ██║██████╔╝███████╗██║        ██║   ██║
╚██╗ ██╔╝██╔═══╝ ╚════██║██║        ██║   ██║
 ╚████╔╝ ██║     ███████║╚██████╗   ██║   ██║
  ╚═══╝  ╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚═╝`

// homeView is the dashboard shown when no content page is active.
func (m *model) homeView() string {
	return "\n" + titleStyle.Render(homeArt)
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
	_ = m.store.Save()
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
				_ = m.store.Save()
			}
			return
		}
	}
}
