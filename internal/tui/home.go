package tui

// homeView is the dashboard shown when no content page is active — profile
// info only; the menu lives in the sidebar.
func (m *Model) homeView() string {
	out := titleStyle.Render("home") + "\n\n"
	if p, ok := m.selectedProfile(); ok {
		out += "profile: " + p.Name + "\n"
		out += "host: " + p.Host + "\n"
		out += "ip: " + orDash(p.IP) + "\n"
		out += "port: " + itoa(p.Port) + "\n\n"
	} else {
		out += dimStyle.Render("(no profile)") + "\n\n"
	}
	out += dimStyle.Render("sidebar: ") + hintJoin(
		hint("↑/↓", "move"), hint("Enter", "open"), hint("1-8", "jump"), hint("←/→", "cycle profile"),
	)
	return out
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

// selectProfile switches the selected profile by ID or name — a continued
// session reconnects against its own profile.
func (m *Model) selectProfile(id string) {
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
