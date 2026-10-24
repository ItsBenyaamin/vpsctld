package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/display"
	"vpscontroller/internal/vault"
)

// sessionsState: list + substring filter (plan T20 test asserts filter and
// visible()).
type sessionsState struct {
	cursor    int
	filter    string
	filtering bool
	input     textinput.Model

	// Delete confirm (d): Cancel-first select, same convention as Commands.
	deleteModal bool
	deleteSel   selectState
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
	slices.SortFunc(out, func(a, b vault.SessionRec) int {
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	return out
}

func (s sessionsState) view(m *model) string {
	if s.deleteModal {
		return m.dialog(s.deleteSel.inner())
	}
	recs := s.visible(m.store.Data().Sessions)
	var b strings.Builder
	b.WriteString(titleStyle.Render("sessions") + "\n\n")
	if s.filtering {
		b.WriteString("/" + s.input.View() + "\n")
	}
	if len(recs) == 0 {
		b.WriteString(dimStyle.Render("(no sessions)") + "\n")
	}
	for i, r := range recs {
		name, kind := display.Text(r.Name), display.Text(r.Kind)
		line := fmt.Sprintf("  %s  [%s]  %s", name, kind, r.UpdatedAt.Format("2006-01-02 15:04"))
		if i == s.cursor {
			line = selStyle.Render("> " + name + "  [" + kind + "]  " + r.UpdatedAt.Format("2006-01-02 15:04"))
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n" + hintJoin(
		hint("/", "filter"),
		hint("Enter", "open"),
		hint("r", "rename"),
		hint("d", "delete"),
		hint("Esc", "back"),
	))
	return b.String()
}

func (m *model) updateSessions(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	if m.sessions.deleteModal {
		return m.updateSessionDelete(km)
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
			case 'd':
				// Confirm first — same Cancel-first modal as Commands.
				if m.sessions.cursor < len(recs) {
					m.sessions.deleteModal = true
					m.sessions.deleteSel = newSelect("delete session?",
						"Cancel", "Delete "+display.Text(recs[m.sessions.cursor].Name))
					m.lastEsc = time.Time{} // opening a modal isn't a page step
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

// updateSessionDelete drives the delete confirm (Cancel-first); Esc is
// handled by the page's back step, which closes the modal first.
func (m *model) updateSessionDelete(km tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.sessions.deleteSel.move(km) {
		return m, nil
	}
	if km.Type != tea.KeyEnter {
		return m, nil
	}
	// Enter always closes; only the Delete choice removes the session.
	m.sessions.deleteModal = false
	if !strings.HasPrefix(m.sessions.deleteSel.chosen(), "Delete") {
		return m, nil
	}
	recs := m.sessions.visible(m.store.Data().Sessions)
	if m.sessions.cursor >= len(recs) {
		return m, nil
	}
	id := recs[m.sessions.cursor].ID
	d := m.store.Data()
	d.Sessions = slices.DeleteFunc(d.Sessions, func(s vault.SessionRec) bool {
		return s.ID == id
	})
	_ = m.store.Save()
	m.sessions.cursor = 0
	return m, nil
}
