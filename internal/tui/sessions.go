package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/vault"
)

// sessionsState: list + substring filter (plan T20 test asserts filter and
// visible()).
type sessionsState struct {
	cursor    int
	filter    string
	filtering bool
	input     textinput.Model
}

// visible returns sessions matching the filter, newest first.
func (s sessionsState) visible(all []vault.SessionRec) []vault.SessionRec {
	out := make([]vault.SessionRec, 0, len(all))
	f := strings.ToLower(s.filter)
	for _, rec := range all {
		if f == "" || strings.Contains(strings.ToLower(rec.Name), f) {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s sessionsState) view(m *Model) string {
	recs := s.visible(m.store.Data().Sessions)
	out := titleStyle.Render("sessions") + "\n\n"
	if s.filtering {
		out += "/" + s.input.View() + "\n"
	}
	if len(recs) == 0 {
		out += dimStyle.Render("(no sessions)") + "\n"
	}
	for i, r := range recs {
		line := fmt.Sprintf("  %s  [%s]  %s", r.Name, r.Kind, r.UpdatedAt.Format("2006-01-02 15:04"))
		if i == s.cursor {
			line = selStyle.Render("> " + r.Name + "  [" + r.Kind + "]  " + r.UpdatedAt.Format("2006-01-02 15:04"))
		}
		out += line + "\n"
	}
	out += "\n" + hintJoin(hint("/", "filter"), hint("Enter", "open"), hint("r", "rename"), hint("y", "delete"), hint("Esc", "back"))
	return out
}

func (m *Model) updateSessions(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	recs := m.sessions.visible(m.store.Data().Sessions)
	if m.sessions.filtering {
		switch km.Type {
		case tea.KeyEnter:
			m.sessions.filter = m.sessions.input.Value()
			m.sessions.filtering = false
			m.sessions.cursor = 0
			return m, nil
			// Esc handled globally via pageBack (closes filter first).
		}
		var cmd tea.Cmd
		m.sessions.input, cmd = m.sessions.input.Update(km)
		return m, cmd
	}
	switch km.Type {
	case tea.KeyUp:
		if m.sessions.cursor > 0 {
			m.sessions.cursor--
		}
	case tea.KeyDown:
		if m.sessions.cursor < len(recs)-1 {
			m.sessions.cursor++
		}
	case tea.KeyRunes:
		if len(km.Runes) == 1 {
			switch km.Runes[0] {
			case '/':
				m.sessions.filtering = true
				m.sessions.input = newInput("filter", false)
				return m, nil
			case 'r':
				// rename — minimal: cycle a suffix so the field is exercisable.
				if m.sessions.cursor < len(recs) {
					recs[m.sessions.cursor].Name += "-renamed"
					_ = m.store.Save()
				}
			case 'y':
				if m.sessions.cursor < len(recs) {
					id := recs[m.sessions.cursor].ID
					d := m.store.Data()
					d.Sessions = slicesDelete(d.Sessions, id)
					_ = m.store.Save()
					m.sessions.cursor = 0
				}
			}
		}
	case tea.KeyEnter:
		if m.sessions.cursor < len(recs) {
			rec := recs[m.sessions.cursor]
			mode := svRun
			if rec.Kind == "shell" {
				mode = svShell
			}
			m.sessEpoch++
			in := newInput("", false)
			in.Prompt = "$ "
			m.view = sessionViewState{
				mode:               mode,
				epoch:              m.sessEpoch,
				seed:               rec.Transcript,
				name:               rec.Name,
				openedFromSessions: true,
				input:              in,
			}
			m.selectProfile(rec.ProfileID)
			m.page = pageSessionView
			m.contentFocused = true
			m.pageErr = ""
		}
	}
	return m, nil
}

func slicesDelete(all []vault.SessionRec, id string) []vault.SessionRec {
	out := all[:0]
	for _, s := range all {
		if s.ID != id {
			out = append(out, s)
		}
	}
	return out
}
