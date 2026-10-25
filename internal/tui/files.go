package tui

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vpscontroller/internal/client"
)

// Files wizard steps: direction select, then linear path prompts, then the
// transfer itself and its result screen.
const (
	filesDir        = iota // Upload / Download select
	filesLocal             // upload: local source path
	filesRemoteDest        // upload: remote destination
	filesRemoteSrc         // download: remote source path
	filesBusy              // connecting / transfer in progress
	filesDone              // result: success bar or failure reason
)

// filesState: linear Upload/Download flow — direction select, then path
// prompts stacked under each other. The transfer screen shows the dial /
// failover log and a progress bar; the result screen keeps the outcome.
type filesState struct {
	step      int
	dirSel    selectState
	input     textinput.Model
	localPath string // upload source
	remoteSrc string // download source (remote path)
	remoteDst string // upload destination (remote path)

	// Transfer screen state.
	epoch     int      // stale-message guard (a new transfer/re-entry bumps it)
	upload    bool     // direction of the running/last transfer
	local     string   // resolved local side (download path computed at start)
	remote    string   // resolved remote side
	logs      []string // dialing… + failover notices, oldest first
	progDone  int64
	progTotal int64
	started   time.Time
	err       string // failure reason shown on the result screen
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
		out += "Enter the destination on remote (a folder keeps the file name):\n"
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
	case filesBusy:
		out := titleStyle.Render("files — "+s.dirLabel()) + "\n\n"
		out += "  " + dimStyle.Render("local: "+s.local) + "\n"
		out += "  " + dimStyle.Render("remote: "+s.remote) + "\n\n"
		for _, l := range s.visibleLogs() {
			out += "  " + dimStyle.Render(l) + "\n"
		}
		out += "\n" + progressLine(s.progDone, s.progTotal, s.started, m.progressWidth()) + "\n"
		out += "\n" + hintJoin(hint("…", "transferring — please wait"))
		return out
	default: // filesDone
		out := titleStyle.Render("files — "+s.dirLabel()) + "\n\n"
		out += "  " + dimStyle.Render("local: "+s.local) + "\n"
		out += "  " + dimStyle.Render("remote: "+s.remote) + "\n\n"
		if s.err != "" {
			out += errStyle.Render("transfer failed") + "\n"
			out += errStyle.Render(s.err) + "\n"
		} else {
			out += progressLine(s.progTotal, s.progTotal, s.started, m.progressWidth()) + "\n"
			out += valueStyle.Render("sha256 verified") + "  " +
				dimStyle.Render("in "+time.Since(s.started).Round(100*time.Millisecond).String()) + "\n"
		}
		out += "\n" + hintJoin(hint("Enter", "done"), hint("Esc", "done"))
		return out
	}
}

func (s *filesState) dirLabel() string {
	if s.upload {
		return "upload"
	}
	return "download"
}

// visibleLogs keeps the newest dial notices — a long failover walk must not
// push the progress bar off the screen.
func (s *filesState) visibleLogs() []string {
	const maxLines = 6
	if len(s.logs) <= maxLines {
		return s.logs
	}
	return s.logs[len(s.logs)-maxLines:]
}

// beginFiles resets the wizard to the direction select.
func (m *model) beginFiles() {
	m.files = filesState{
		step:   filesDir,
		dirSel: newSelect("direction", "Upload", "Download"),
		epoch:  m.files.epoch + 1, // invalidate messages from an abandoned transfer
	}
}

type transferProgressMsg struct {
	epoch       int
	done, total int64
}
type transferLogMsg struct {
	epoch int
	text  string
}
type transferDoneMsg struct {
	epoch int
	err   error
}

func (m *model) updateFiles(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case transferLogMsg:
		if msg.epoch == m.files.epoch && m.files.step == filesBusy {
			m.files.logs = append(m.files.logs, msg.text)
		}
		return m, m.awaitMsg()
	case transferProgressMsg:
		if msg.epoch == m.files.epoch && m.files.step == filesBusy {
			m.files.progDone, m.files.progTotal = msg.done, msg.total
		}
		return m, m.awaitMsg()
	case transferDoneMsg:
		if msg.epoch != m.files.epoch || m.files.step != filesBusy {
			return m, m.awaitMsg()
		}
		m.files.step = filesDone
		if msg.err != nil {
			m.files.err = msg.err.Error()
		} else {
			m.files.progDone = m.files.progTotal
		}
		return m, nil
	case tea.KeyMsg:
		switch m.files.step {
		case filesBusy:
			return m, nil // the walk bounds itself; let it finish
		case filesDone:
			if msg.Type == tea.KeyEnter || msg.Type == tea.KeyEsc {
				m.beginFiles()
			}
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
	case filesBusy:
		return true // don't abandon a transfer mid-flight
	case filesDone:
		m.beginFiles()
		return true
	}
	return false
}

// transferPaths picks the local/remote pair for the transfer direction:
// upload sends localPath -> remoteDst; download fetches remoteSrc into the
// download directory.
func (m *model) transferPaths(upload bool) (local, remote string) {
	if upload {
		return m.files.localPath, resolveRemoteDest(m.files.remoteDst, m.files.localPath)
	}
	dlDir := "."
	if m.store != nil {
		if d := m.store.Data().Settings.DownloadDir; d != "" {
			dlDir = expandHome(d)
		}
	}
	return filepath.Join(dlDir, filepath.Base(m.files.remoteSrc)), m.files.remoteSrc
}

// startTransfer launches Put (upload) or Get (download) in a goroutine,
// streaming the connection log and byte progress into the transfer screen.
func (m *model) startTransfer(upload bool) (tea.Model, tea.Cmd) {
	p, ok := m.selectedProfile()
	if !ok {
		m.pageErr = "no profile"
		return m, nil
	}
	verifier := verifierFor(p)
	m.files.epoch++
	epoch := m.files.epoch
	m.files.step = filesBusy
	m.files.upload = upload
	m.files.err = ""
	m.files.progDone, m.files.progTotal = 0, 0
	m.files.started = time.Now()
	local, remote := m.transferPaths(upload)
	m.files.local, m.files.remote = local, remote
	m.files.logs = []string{"dialing " + dialTarget(p, "") + "…"}
	ch := m.waiting
	notice := func(proto string, cause error, next string) {
		select {
		case ch <- transferLogMsg{epoch: epoch, text: client.NoticeMessage(proto, cause, next)}:
		default: // channel full — drop the notice, never block the dial
		}
	}
	progress := client.Progress(func(done, total int64) {
		select {
		case ch <- transferProgressMsg{epoch: epoch, done: done, total: total}:
		default:
		}
	})
	opts := client.TransferOptions{Progress: progress, Notice: notice}
	return m, tea.Batch(func() tea.Msg {
		var err error
		if upload {
			err = client.Put(context.Background(), p, verifier, local, remote, opts)
		} else {
			err = client.Get(context.Background(), p, verifier, remote, local, opts)
		}
		select {
		case ch <- transferDoneMsg{epoch: epoch, err: err}:
		default: // nobody is watching (user left the page) — drop it
		}
		return nil
	}, m.awaitMsg())
}

// resolveRemoteDest applies cp semantics to the upload destination before
// dialing, so the transfer screen shows where the file actually lands: a
// path ending in "/" (or a bare "~" / ".") names a directory and takes the
// local file name. The server repeats the check with os.Lstat, which also
// catches a directory typed without the trailing slash. Remote paths are
// POSIX, hence "path" rather than "filepath".
func resolveRemoteDest(dst, local string) string {
	if dst != "~" && dst != "." && !strings.HasSuffix(dst, "/") {
		return dst
	}
	return path.Join(dst, path.Base(filepath.ToSlash(local)))
}

// progressWidth is the usable width of the progress line inside the page.
func (m *model) progressWidth() int {
	cols, _ := m.paneSize()
	w := cols - 6
	if w < 24 {
		w = 24
	}
	return w
}

// progressLine renders a bar plus percentage, byte counts and the average
// rate: "██████████░░░░░░░░░░  50%  10.0/20.0 MiB  8.1 MiB/s".
func progressLine(done, total int64, started time.Time, width int) string {
	if total <= 0 {
		return valueStyle.Render(humanBytes(done)) + dimStyle.Render(" transferred")
	}
	pct := int(done * 100 / total)
	if pct > 100 {
		pct = 100
	}
	if pct < 0 {
		pct = 0
	}
	rate := ""
	if elapsed := time.Since(started).Seconds(); elapsed > 0.2 && done > 0 {
		rate = "  " + humanBytes(int64(float64(done)/elapsed)) + "/s"
	}
	label := fmt.Sprintf(" %3d%%  %s/%s%s", pct, humanBytes(done), humanBytes(total), rate)
	barW := width - lipgloss.Width(label)
	if barW < 10 {
		barW = 10
	}
	if barW > 48 {
		barW = 48
	}
	filled := int(int64(barW) * done / total)
	if filled > barW {
		filled = barW
	}
	if filled < 0 {
		filled = 0
	}
	bar := valueStyle.Render(strings.Repeat("█", filled)) +
		dimStyle.Render(strings.Repeat("░", barW-filled))
	return bar + dimStyle.Render(label)
}

// humanBytes renders a byte count in binary units (B / KiB / MiB / …).
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
