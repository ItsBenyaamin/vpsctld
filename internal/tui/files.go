package tui

import (
	"context"
	"errors"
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
// transfer itself, its destination-conflict prompt and the result screen.
const (
	filesDir        = iota // Upload / Download select
	filesLocal             // upload: local source path
	filesFolderAsk         // upload: the source is a folder — zip or cancel
	filesRemoteDest        // upload: remote destination
	filesRemoteSrc         // download: remote source path
	filesBusy              // connecting / zipping / transfer in progress
	filesConflict          // the destination folder exists: discard/merge/replace
	filesDone              // result: success bar or failure reason
)

// filesState: linear Upload/Download flow — direction select, then path
// prompts stacked under each other. The transfer screen shows the dial /
// failover log, the current phase and a progress bar; the result screen
// keeps the outcome.
type filesState struct {
	step      int
	dirSel    selectState
	folderSel selectState // folder prompt: Zip and upload / Cancel
	conflict  selectState // existing destination: discard / merge / replace
	input     textinput.Model
	localPath string // upload source
	remoteSrc string // download source (remote path)
	remoteDst string // upload destination (remote path)
	folder    bool   // upload source is a folder → zip-and-extract flow

	// Folder upload state. archive is kept between a conflict and the merge/
	// replace retry so the folder is only zipped once.
	archive   *client.FolderArchive
	archFiles int

	// Transfer screen state.
	epoch     int      // stale-message guard (a new transfer/re-entry bumps it)
	upload    bool     // direction of the running/last transfer
	local     string   // resolved local side (download path computed at start)
	remote    string   // resolved remote side
	phase     string   // "zipping" / "uploading" — shown above the bar
	logs      []string // dialing… + failover notices, oldest first
	progDone  int64
	progTotal int64
	started   time.Time
	err       string // failure reason shown on the result screen

	// Throughput samples (bytes/sec between progress updates) feeding
	// the transfer sparkline — display only, computed from real deltas.
	samples      []float64
	lastSampleAt time.Time
	lastBytes    int64

	// ctx/cancel scope the running zip/transfer: abandoning the page
	// or closing the app cancels the context instead of leaving an
	// uncancellable context.Background transfer running behind the UI.
	ctx    context.Context
	cancel context.CancelFunc
}

// cancelTransfer aborts the running zip/transfer, if any.
func (s *filesState) cancelTransfer() {
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.ctx = nil
}

// newTransferCtx replaces any previous transfer context with a fresh one.
func (s *filesState) newTransferCtx() context.Context {
	s.cancelTransfer()
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s.ctx
}

// transferCtx returns the running transfer's context (Background if none).
func (s *filesState) transferCtx() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

func (s *filesState) view(m *model) string {
	cols, _ := m.paneSize()
	pw := m.panelWidth()
	innerW := cols - 4
	if pw == 0 {
		innerW = 60
	}
	switch s.step {
	case filesDir:
		return m.dialog(s.dirSel.inner())
	case filesLocal:
		out := dimStyle.Render("direction: Upload") + "\n\n"
		out += "Enter file or folder path on your device:\n"
		out += s.input.View() + "\n"
		if sugg := m.pathSuggestLine(); sugg != "" {
			out += sugg + "\n"
		}
		out += "\n" + hintJoin(hint("Enter", "next"), hint("Esc", "back"), hint("Tab", "complete"))
		return panel("files — upload", out, pw, 0)
	case filesFolderAsk:
		out := valueStyle.Render(s.localPath) + "\n"
		out += dimStyle.Render("is a folder — it cannot be sent as a plain file.") + "\n\n"
		out += dimStyle.Render("Zip it here, send one archive, and extract it on the") + "\n"
		out += dimStyle.Render("server into a folder with the same name?") + "\n\n"
		optW := innerW
		if pw == 0 {
			optW = 0
			for _, o := range s.folderSel.options {
				optW = max(optW, len(o)+2)
			}
		}
		for i, opt := range s.folderSel.options {
			if i == s.folderSel.cursor {
				out += selBar("▸ "+opt, optW) + "\n"
			} else {
				out += "  " + opt + "\n"
			}
		}
		out += "\n" + hintJoin(hint("↑/↓", "move"), hint("Enter", "select"), hint("Esc", "back"))
		return panel("files — upload", out, pw, 0)
	case filesRemoteDest:
		what := "file name"
		if s.folder {
			what = "folder name"
		}
		out := dimStyle.Render("direction: Upload") + "\n"
		out += dimStyle.Render("local: "+s.localPath) + "\n\n"
		out += "Enter the destination on remote (a folder keeps the " + what + "):\n"
		out += s.input.View() + "\n"
		out += "\n" + hintJoin(hint("Enter", "transfer"), hint("Esc", "back"))
		return panel("files — upload", out, pw, 0)
	case filesRemoteSrc:
		out := dimStyle.Render("direction: Download") + "\n\n"
		out += "Enter file or folder path on the remote:\n"
		out += s.input.View() + "\n"
		out += "\n" + hintJoin(hint("Enter", "transfer"), hint("Esc", "back"))
		return panel("files — download", out, pw, 0)
	case filesBusy:
		out := dimStyle.Render("local: "+s.local) + "\n"
		out += dimStyle.Render("remote: "+s.remote) + "\n\n"
		for _, l := range s.visibleLogs() {
			out += dimStyle.Render(wrapErr(l, innerW)) + "\n"
		}
		if s.phase != "" {
			out += "\n" + valueStyle.Render(s.phase+"…") + "\n"
		}
		out += "\n" + progressLine(s.progDone, s.progTotal, s.started, m.progressWidth()) + "\n"
		if len(s.samples) > 0 {
			out += labelStyle.Render("rate ") + sparkline(s.samples, max(8, innerW-6)) + "\n"
		}
		out += "\n" + hintJoin(hint("…", "transferring — please wait"))
		return panel("files — "+s.dirLabel(), out, pw, 0)
	case filesConflict:
		return m.dialog(s.conflict.inner())
	default: // filesDone
		out := dimStyle.Render("local: "+s.local) + "\n"
		out += dimStyle.Render("remote: "+s.remote) + "\n\n"
		if s.err != "" {
			out += errStyle.Render("transfer failed") + "\n"
			out += errStyle.Render(wrapErr(s.err, innerW)) + "\n"
		} else {
			out += progressLine(s.progTotal, s.progTotal, s.started, m.progressWidth()) + "\n"
			what := "sha256 verified"
			if s.folder {
				what = fmt.Sprintf("%d files extracted · sha256 verified", s.archFiles)
			}
			out += valueStyle.Render(what) + "  " +
				dimStyle.Render("in "+time.Since(s.started).Round(100*time.Millisecond).String()) + "\n"
		}
		out += "\n" + hintJoin(hint("Enter", "done"), hint("Esc", "done"))
		return panel("files — "+s.dirLabel(), out, pw, 0)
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

// discardArchive removes the cached folder zip (a no-op without one).
func (s *filesState) discardArchive() {
	if s.archive != nil {
		_ = s.archive.Close()
		s.archive = nil
	}
}

// beginFiles resets the wizard to the direction select.
func (m *model) beginFiles() {
	m.files.cancelTransfer() // abandoning the wizard aborts its transfer
	m.files.discardArchive()
	m.files = filesState{
		step:   filesDir,
		dirSel: newSelect("direction", "Upload", "Download"),
		epoch:  m.files.epoch + 1, // invalidate messages from an abandoned transfer
	}
}

type transferProgressMsg struct {
	epoch       int
	phase       string // "zipping", "uploading" or "downloading"
	done, total int64
}
type transferLogMsg struct {
	epoch int
	text  string
}
type transferZippedMsg struct {
	epoch int
	arc   *client.FolderArchive
	err   error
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
			if m.files.phase != msg.phase {
				m.files.phase = msg.phase
				m.files.started = time.Now() // the rate is per phase
				m.files.samples = nil
				m.files.lastSampleAt = time.Time{}
			}
			now := time.Now()
			if !m.files.lastSampleAt.IsZero() {
				if dt := now.Sub(m.files.lastSampleAt).Seconds(); dt > 0 {
					rate := float64(msg.done-m.files.lastBytes) / dt
					if rate < 0 {
						rate = 0
					}
					m.files.samples = append(m.files.samples, rate)
				}
			}
			m.files.lastSampleAt = now
			m.files.lastBytes = msg.done
			m.files.progDone, m.files.progTotal = msg.done, msg.total
		}
		return m, m.awaitMsg()
	case transferZippedMsg:
		if msg.epoch != m.files.epoch || m.files.step != filesBusy {
			if msg.arc != nil {
				_ = msg.arc.Close() // nobody is waiting for this archive
			}
			return m, m.awaitMsg()
		}
		if msg.err != nil {
			if msg.arc != nil {
				_ = msg.arc.Close() // a partial archive is never uploaded
			}
			m.files.cancelTransfer()
			m.files.step = filesDone
			m.files.err = msg.err.Error()
			return m, nil
		}
		m.files.archive = msg.arc
		m.files.archFiles = msg.arc.Files
		m.files.phase = ""
		m.files.progDone, m.files.progTotal = 0, 0
		return m, tea.Batch(m.uploadCmd(m.files.epoch, client.ConflictRefuse), m.awaitMsg())
	case transferDoneMsg:
		if msg.epoch != m.files.epoch || m.files.step != filesBusy {
			return m, m.awaitMsg()
		}
		m.files.cancelTransfer() // the transfer that produced this verdict is over
		if errors.Is(msg.err, client.ErrDestExists) && m.files.archive != nil {
			// The destination folder already exists: ask before touching it.
			m.files.step = filesConflict
			m.files.conflict = newSelect("destination folder already exists",
				"Discard upload (keep the existing folder)",
				"Merge into the existing folder",
				"Replace the existing folder")
			m.files.conflict.danger = 2 // replace is destructive — red
			return m, nil
		}
		m.files.discardArchive()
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
		case filesConflict:
			if m.files.conflict.move(msg) {
				return m, nil
			}
			if msg.Type == tea.KeyEnter {
				return m.resolveConflict()
			}
			return m, nil
		case filesDone:
			if msg.Type == tea.KeyEnter || msg.Type == tea.KeyEsc {
				m.beginFiles()
			}
			return m, nil
		case filesFolderAsk:
			if m.files.folderSel.move(msg) {
				return m, nil
			}
			if msg.Type == tea.KeyEnter {
				if m.files.folderSel.chosen() == "Zip and upload" {
					m.files.step = filesRemoteDest
					m.files.input = newInput("remote destination", false)
				} else {
					m.files.folder = false
					m.files.step = filesLocal
					m.files.input = newInput("local path", false)
					m.files.input.SetValue(m.files.localPath)
				}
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
				fi, err := os.Stat(local)
				if err != nil {
					m.pageErr = "local file not found: " + local
					return m, nil
				}
				if fi.IsDir() {
					m.files.localPath = local
					m.files.folder = true
					m.files.input.SetValue("")
					m.files.folderSel = newSelect("upload a folder?", "Zip and upload", "Cancel")
					m.files.step = filesFolderAsk
					return m, nil
				}
				if !fi.Mode().IsRegular() {
					m.pageErr = "not a regular file: " + local
					return m, nil
				}
				m.files.localPath = local
				m.files.folder = false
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

// resolveConflict applies the choice from the destination-exists dialog.
func (m *model) resolveConflict() (tea.Model, tea.Cmd) {
	switch m.files.conflict.cursor {
	case 0: // discard: nothing on the server is touched
		m.backToDest()
		return m, nil
	case 1:
		return m, m.retryUpload(client.ConflictMerge)
	case 2:
		return m, m.retryUpload(client.ConflictReplace)
	}
	return m, nil
}

// retryUpload re-runs the upload from the cached archive under mode.
func (m *model) retryUpload(mode client.ConflictMode) tea.Cmd {
	m.files.newTransferCtx()
	m.files.step = filesBusy
	m.files.err = ""
	m.files.phase = ""
	m.files.progDone, m.files.progTotal = 0, 0
	m.files.started = time.Now()
	m.files.logs = append(m.files.logs, "server said the folder exists — retrying with "+string(mode))
	return m.uploadCmd(m.files.epoch, mode)
}

// backToDest returns to the destination prompt with the typed path restored.
func (m *model) backToDest() {
	m.files.discardArchive()
	m.files.phase = ""
	m.files.step = filesRemoteDest
	m.files.input = newInput("remote destination", false)
	m.files.input.SetValue(m.files.remoteDst)
}

// filesBack steps the wizard back one; false = at direction select (exit).
func (m *model) filesBack() bool {
	switch m.files.step {
	case filesLocal:
		m.files.step = filesDir
		return true
	case filesFolderAsk:
		m.files.folder = false
		m.files.step = filesLocal
		m.files.input = newInput("local path", false)
		m.files.input.SetValue(m.files.localPath)
		return true
	case filesRemoteDest:
		if m.files.folder {
			m.files.step = filesFolderAsk
			m.files.folderSel = newSelect("upload a folder?", "Zip and upload", "Cancel")
			return true
		}
		m.files.step = filesLocal
		m.files.input = newInput("local path", false)
		m.files.input.SetValue(m.files.localPath)
		return true
	case filesRemoteSrc:
		m.files.step = filesDir
		return true
	case filesBusy:
		return true // don't abandon a transfer mid-flight
	case filesConflict:
		m.backToDest()
		return true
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

// Transfer seams (tests swap these to observe routing without a server).
var (
	putFileFn    = client.Put
	getFileFn    = client.Get
	putArchiveFn = client.PutArchive
)

// transferKind selects which client call a transfer runs. It is a pure
// function of direction + folder so the routing can be unit-tested directly
// (and so startTransfer can never again send a Put for a download).
type transferKind int

const (
	transferKindPut transferKind = iota
	transferKindPutArchive
	transferKindGet
	transferKindUnsupported // folder download: no client/server support
)

func transferCmdKind(upload, folder bool) transferKind {
	if !upload {
		if folder {
			// Unreachable from the wizard today (folder is only set on
			// the upload path): the server refuses non-regular files on
			// Get and there is no GetArchive, so a folder download has
			// no transport. Surface a clear error instead of guessing.
			return transferKindUnsupported
		}
		return transferKindGet
	}
	if folder {
		return transferKindPutArchive
	}
	return transferKindPut
}

// downloadDest picks the localPath handed to client.Get for a download
// whose display/resume path is local (transferPaths: downloadDir/basename).
// Get treats an existing directory as "join the sanitized server-offered
// name under it" and any other path as the literal destination file, so
// passing the (existing) download directory aligns both paths: Get joins
// the sanitized basename onto the same file transferPaths computed. When
// the directory does not exist we pass the full file path, preserving
// Get's create-the-file failure for a missing parent.
func downloadDest(local string) string {
	dir := filepath.Dir(local)
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		return dir
	}
	return local
}

// startTransfer launches the transfer in a goroutine, streaming the
// connection log, the current phase and byte progress into the transfer
// screen. A folder is zipped first and uploaded as one archive.
func (m *model) startTransfer(upload bool) (tea.Model, tea.Cmd) {
	p, ok := m.selectedProfile()
	if !ok {
		m.pageErr = "no profile"
		return m, nil
	}
	m.files.epoch++
	epoch := m.files.epoch
	m.files.newTransferCtx()
	m.files.discardArchive() // a previous attempt's zip is stale
	m.files.step = filesBusy
	m.files.upload = upload
	m.files.err = ""
	m.files.phase = ""
	m.files.archFiles = 0
	m.files.progDone, m.files.progTotal = 0, 0
	m.files.started = time.Now()
	m.files.samples = nil
	m.files.lastSampleAt = time.Time{}
	m.files.lastBytes = 0
	local, remote := m.transferPaths(upload)
	m.files.local, m.files.remote = local, remote
	switch transferCmdKind(upload, m.files.folder) {
	case transferKindPutArchive:
		m.files.logs = []string{"zipping " + local + "…"}
		return m, tea.Batch(m.zipCmd(epoch), m.awaitMsg())
	case transferKindUnsupported:
		m.files.step = filesDone
		m.files.err = "downloading a folder is not supported — download a single file"
		m.files.cancelTransfer()
		return m, nil
	case transferKindGet:
		m.files.logs = []string{"dialing " + dialTarget(p, "") + "…"}
		return m, tea.Batch(m.downloadCmd(epoch), m.awaitMsg())
	default: // transferKindPut
		m.files.logs = []string{"dialing " + dialTarget(p, "") + "…"}
		return m, tea.Batch(m.uploadCmd(epoch, client.ConflictRefuse), m.awaitMsg())
	}
}

// zipCmd packs the folder off the UI goroutine and reports the archive back.
func (m *model) zipCmd(epoch int) tea.Cmd {
	local := m.files.local
	ctx := m.files.transferCtx()
	ch := m.waiting
	notice := func(line string) {
		select {
		case ch <- transferLogMsg{epoch: epoch, text: line}:
		default: // channel full — drop the notice, never block the zip
		}
	}
	progress := client.Progress(func(done, total int64) {
		select {
		case ch <- transferProgressMsg{epoch: epoch, phase: "zipping", done: done, total: total}:
		default:
		}
	})
	return func() tea.Msg {
		arc, err := client.ZipFolder(ctx, local,
			client.ZipOptions{Progress: progress, Notice: notice})
		return transferZippedMsg{epoch: epoch, arc: arc, err: err}
	}
}

// uploadCmd runs the upload half of the transfer (Put, or PutArchive for a
// folder) and posts its outcome to the async funnel.
func (m *model) uploadCmd(epoch int, mode client.ConflictMode) tea.Cmd {
	p, ok := m.selectedProfile()
	if !ok {
		return func() tea.Msg { return transferDoneMsg{epoch: epoch, err: errors.New("no profile")} }
	}
	verifier := verifierFor(p)
	local, remote := m.files.local, m.files.remote
	arc := m.files.archive
	ch := m.waiting
	notice := func(proto string, cause error, next string) {
		select {
		case ch <- transferLogMsg{epoch: epoch, text: client.NoticeMessage(proto, cause, next)}:
		default: // channel full — drop the notice, never block the dial
		}
	}
	progress := client.Progress(func(done, total int64) {
		select {
		case ch <- transferProgressMsg{epoch: epoch, phase: "uploading", done: done, total: total}:
		default:
		}
	})
	opts := client.TransferOptions{Progress: progress, Notice: notice}
	ctx := m.files.transferCtx()
	return func() tea.Msg {
		var err error
		if arc != nil {
			err = putArchiveFn(ctx, p, verifier, arc, remote,
				client.ArchiveOptions{TransferOptions: opts, Mode: mode})
		} else {
			err = putFileFn(ctx, p, verifier, local, remote, opts)
		}
		// Terminal message: never drop it (a drop strands the wizard on
		// the busy screen); park until the tea loop drains the funnel.
		sendWaitTerminal(ch, transferDoneMsg{epoch: epoch, err: err})
		return nil
	}
}

// downloadCmd runs the download half of the transfer (client.Get) and posts
// its outcome to the async funnel. It mirrors uploadCmd's progress/notice/
// ctx plumbing exactly; only the direction — and the "downloading" phase —
// differ.
func (m *model) downloadCmd(epoch int) tea.Cmd {
	p, ok := m.selectedProfile()
	if !ok {
		return func() tea.Msg { return transferDoneMsg{epoch: epoch, err: errors.New("no profile")} }
	}
	verifier := verifierFor(p)
	local, remote := downloadDest(m.files.local), m.files.remote
	ch := m.waiting
	notice := func(proto string, cause error, next string) {
		select {
		case ch <- transferLogMsg{epoch: epoch, text: client.NoticeMessage(proto, cause, next)}:
		default: // channel full — drop the notice, never block the dial
		}
	}
	progress := client.Progress(func(done, total int64) {
		select {
		case ch <- transferProgressMsg{epoch: epoch, phase: "downloading", done: done, total: total}:
		default:
		}
	})
	opts := client.TransferOptions{Progress: progress, Notice: notice}
	ctx := m.files.transferCtx()
	return func() tea.Msg {
		err := getFileFn(ctx, p, verifier, remote, local, opts)
		sendWaitTerminal(ch, transferDoneMsg{epoch: epoch, err: err})
		return nil
	}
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

// progressLine renders the transfer gauge (bubbles/progress via gauge)
// plus percentage, byte counts and the average rate:
// "██████████░░░░░░░░░░ 50% 10.0/20.0 MiB 8.1 MiB/s". The bar is capped
// at 48 cells; an unknown total degrades to a byte count.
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
	return gaugeBar(float64(done)/float64(total), barW) + dimStyle.Render(label)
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
