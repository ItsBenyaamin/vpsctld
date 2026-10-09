package tui

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/client"
)

// filesState: put/get with progress messages (plan T20).
type filesState struct {
	input     textinput.Model
	getMode   bool
	progDone  int64
	progTotal int64
	busy      bool
}

func (s *filesState) view() string {
	out := titleStyle.Render("files") + "\n\n"
	if s.busy {
		if s.progTotal > 0 {
			out += fmt.Sprintf("transfer %d/%d bytes\n", s.progDone, s.progTotal)
		} else {
			out += fmt.Sprintf("transfer %d bytes\n", s.progDone)
		}
		return paneStyle.Render(out)
	}
	mode := "put (local → remote)"
	if s.getMode {
		mode = "get (remote → local)"
	}
	out += mode + "\n"
	out += "path: " + s.input.View() + "\n"
	out += dimStyle.Render("enter submit  p put  g get  esc back")
	return paneStyle.Render(out)
}

type transferProgressMsg struct{ done, total int64 }
type transferDoneMsg struct{ err error }

func (m *Model) updateFiles(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case transferProgressMsg:
		m.files.progDone = msg.done
		m.files.progTotal = msg.total
		return m, m.awaitMsg()
	case transferDoneMsg:
		m.files.busy = false
		if msg.err != nil {
			m.notice = msg.err.Error()
		} else {
			m.notice = "transfer complete"
		}
		return m, nil
	case tea.KeyMsg:
		switch msg.Type {
		case tea.KeyRunes:
			if len(msg.Runes) == 1 {
				switch msg.Runes[0] {
				case 'p':
					m.files.getMode = false
					return m, nil
				case 'g':
					m.files.getMode = true
					return m, nil
				}
			}
			var cmd tea.Cmd
			m.files.input, cmd = m.files.input.Update(msg)
			return m, cmd
		case tea.KeyEnter:
			path := m.files.input.Value()
			m.files.input.SetValue("")
			if path == "" {
				return m, nil
			}
			p, ok := m.selectedProfile()
			if !ok {
				m.notice = "no profile"
				return m, nil
			}
			verifier := auth.KDF(m.pass, p.Salt)
			m.files.busy = true
			m.files.progDone, m.files.progTotal = 0, 0
			ch := m.waiting
			progress := client.Progress(func(done, total int64) {
				select {
				case ch <- transferProgressMsg{done, total}:
				default:
				}
			})
			getMode := m.files.getMode
			dlDir := m.store.Data().Settings.DownloadDir
			if dlDir == "" {
				dlDir = "."
			}
			return m, tea.Batch(func() tea.Msg {
				var err error
				if getMode {
					err = client.Get(context.Background(), p, verifier, path, filepath.Join(dlDir, filepath.Base(path)), progress)
				} else {
					err = client.Put(context.Background(), p, verifier, path, path, progress)
				}
				ch <- transferDoneMsg{err: err}
				return nil
			}, m.awaitMsg())
		}
		var cmd tea.Cmd
		m.files.input, cmd = m.files.input.Update(msg)
		return m, cmd
	}
	return m, nil
}
