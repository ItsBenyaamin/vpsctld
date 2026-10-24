package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/client"
)

// Files wizard steps: direction select, then linear path prompts.
const (
	filesDir        = iota // Upload / Download select
	filesLocal             // upload: local source path
	filesRemoteDest        // upload: remote destination
	filesRemoteSrc         // download: remote source path
	filesBusy              // transfer in progress
)

// filesState: linear Upload/Download flow — direction select, then path
// prompts stacked under each other. No p/g mode toggles.
type filesState struct {
	step      int
	dirSel    selectState
	input     textinput.Model
	localPath string // upload source
	remoteSrc string // download source (remote path)
	remoteDst string // upload destination (remote path)
	progDone  int64
	progTotal int64
}

func (s *filesState) view(m *model) string {
	switch s.step {
	case filesDir:
		return m.dialog(s.dirSel.inner())
	case filesLocal:
		out := titleStyle.Render("files — upload") + "\n\n"
		out += "  " + dimStyle.Render("direction: Upload") + "\n\n"
		out += "Enter file or folder path on your device:\n"
		out += "  " + s.input.View() + "\n"
		if sugg := m.pathSuggestLine(); sugg != "" {
			out += sugg + "\n"
		}
		out += "\n" + hintJoin(hint("Enter", "next"), hint("Esc", "back"), hint("Tab", "complete"))
		return out
	case filesRemoteDest:
		out := titleStyle.Render("files — upload") + "\n\n"
		out += "  " + dimStyle.Render("direction: Upload") + "\n"
		out += "  " + dimStyle.Render("local: "+s.localPath) + "\n\n"
		out += "Enter the destination on remote:\n"
		out += "  " + s.input.View() + "\n"
		out += "\n" + hintJoin(hint("Enter", "transfer"), hint("Esc", "back"))
		return out
	case filesRemoteSrc:
		out := titleStyle.Render("files — download") + "\n\n"
		out += "  " + dimStyle.Render("direction: Download") + "\n\n"
		out += "Enter file or folder path on the remote:\n"
		out += "  " + s.input.View() + "\n"
		out += "\n" + hintJoin(hint("Enter", "transfer"), hint("Esc", "back"))
		return out
	default: // filesBusy
		out := titleStyle.Render("files") + "\n\n"
		if s.progTotal > 0 {
			out += fmt.Sprintf("transfer %d/%d bytes\n", s.progDone, s.progTotal)
		} else {
			out += fmt.Sprintf("transfer %d bytes\n", s.progDone)
		}
		return out
	}
}

// beginFiles resets the wizard to the direction select.
func (m *model) beginFiles() {
	m.files = filesState{
		step:   filesDir,
		dirSel: newSelect("direction", "Upload", "Download"),
	}
}

type transferProgressMsg struct{ done, total int64 }
type transferDoneMsg struct{ err error }

func (m *model) updateFiles(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case transferProgressMsg:
		m.files.progDone = msg.done
		m.files.progTotal = msg.total
		return m, m.awaitMsg()
	case transferDoneMsg:
		m.files.step = filesDir
		if msg.err != nil {
			m.pageErr = msg.err.Error()
		} else {
			m.notice = "transfer complete"
		}
		return m, nil
	case tea.KeyMsg:
		if m.files.step == filesBusy {
			return m, nil
		}
		if m.files.step == filesDir {
			if m.files.dirSel.move(msg) {
				return m, nil
			}
			if msg.Type == tea.KeyEnter {
				if m.files.dirSel.chosen() == "Upload" {
					m.files.step = filesLocal
					m.files.input = newInput("local path", false)
				} else {
					m.files.step = filesRemoteSrc
					m.files.input = newInput("remote path", false)
				}
				return m, nil
			}
			return m, nil
		}
		// Text-input steps.
		switch msg.Type {
		case tea.KeyEnter:
			val := m.files.input.Value()
			if val == "" {
				return m, nil
			}
			switch m.files.step {
			case filesLocal:
				local := expandHome(val)
				if _, err := os.Stat(local); err != nil {
					m.pageErr = "local file not found: " + local
					return m, nil
				}
				m.files.localPath = local
				m.files.input.SetValue("")
				m.files.step = filesRemoteDest
				m.files.input = newInput("remote destination", false)
				return m, nil
			case filesRemoteDest:
				m.files.remoteDst = val
				return m.startTransfer(true)
			case filesRemoteSrc:
				m.files.remoteSrc = val
				return m.startTransfer(false)
			}
			return m, nil
		}
		var cmd tea.Cmd
		m.files.input, cmd = m.files.input.Update(msg)
		return m, cmd
	}
	return m, nil
}

// filesBack steps the wizard back one; false = at direction select (exit).
func (m *model) filesBack() bool {
	switch m.files.step {
	case filesLocal:
		m.files.step = filesDir
		return true
	case filesRemoteDest:
		m.files.step = filesLocal
		m.files.input = newInput("local path", false)
		m.files.input.SetValue(m.files.localPath)
		return true
	case filesRemoteSrc:
		m.files.step = filesDir
		return true
	}
	return false
}

// transferPaths picks the local/remote pair for the transfer direction:
// upload sends localPath -> remoteDst; download fetches remoteSrc into the
// download directory.
func (m *model) transferPaths(upload bool) (local, remote string) {
	if upload {
		return m.files.localPath, m.files.remoteDst
	}
	dlDir := "."
	if m.store != nil {
		if d := m.store.Data().Settings.DownloadDir; d != "" {
			dlDir = expandHome(d)
		}
	}
	return filepath.Join(dlDir, filepath.Base(m.files.remoteSrc)), m.files.remoteSrc
}

// startTransfer launches Put (upload) or Get (download) in a goroutine.
func (m *model) startTransfer(upload bool) (tea.Model, tea.Cmd) {
	p, ok := m.selectedProfile()
	if !ok {
		m.pageErr = "no profile"
		return m, nil
	}
	verifier := verifierFor(p)
	m.files.step = filesBusy
	m.files.progDone, m.files.progTotal = 0, 0
	ch := m.waiting
	progress := client.Progress(func(done, total int64) {
		select {
		case ch <- transferProgressMsg{done: done, total: total}:
		default:
		}
	})
	local, remote := m.transferPaths(upload)
	return m, tea.Batch(func() tea.Msg {
		var err error
		if upload {
			err = client.Put(context.Background(), p, verifier, local, remote, progress)
		} else {
			err = client.Get(context.Background(), p, verifier, remote, local, progress)
		}
		ch <- transferDoneMsg{err: err}
		return nil
	}, m.awaitMsg())
}
