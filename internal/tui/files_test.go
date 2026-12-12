package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vpscontroller/internal/client"
	"vpscontroller/internal/vault"
)

func TestExpandHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"~":          home,
		"~/a/b.txt":  filepath.Join(home, "a", "b.txt"),
		"/abs/path":  "/abs/path",
		"relative/x": "relative/x",
		"~user/x":    "~user/x",
	}
	for in, want := range cases {
		if got := expandHome(in); got != want {
			t.Errorf("expandHome(%q) = %q, want %q", in, got, want)
		}
	}
}

// Upload sends localPath -> remoteDst; download fetches remoteSrc into the
// download directory. The direction must not be swapped.
func TestTransferPaths(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Settings.DownloadDir = "/tmp/dl"
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m.store = st

	m.files.localPath = "/home/ben/up.txt"
	m.files.remoteDst = "/srv/up.txt"
	m.files.remoteSrc = "/var/log/app.log"

	local, remote := m.transferPaths(true)
	if local != "/home/ben/up.txt" || remote != "/srv/up.txt" {
		t.Errorf("upload paths = (%q, %q), want (/home/ben/up.txt, /srv/up.txt)", local, remote)
	}
	local, remote = m.transferPaths(false)
	if remote != "/var/log/app.log" || local != filepath.Join("/tmp/dl", "app.log") {
		t.Errorf("download paths = (%q, %q), want (/tmp/dl/app.log, /var/log/app.log)", local, remote)
	}

	// cp semantics: a destination that names a directory takes the local
	// file name; one that names a file is used verbatim.
	m.files.localPath = "/home/ben/testfileupload.net"
	for dst, want := range map[string]string{
		"/root/somedir/": "/root/somedir/testfileupload.net",
		"~/":             "~/testfileupload.net",
		"~":              "~/testfileupload.net",
		"/":              "/testfileupload.net",
		"/root/somedir":  "/root/somedir", // no slash: the server decides
		"/root/renamed":  "/root/renamed",
	} {
		m.files.remoteDst = dst
		if _, remote := m.transferPaths(true); remote != want {
			t.Errorf("upload dest %q = %q, want %q", dst, remote, want)
		}
	}
}

// The local path step expands ~ and refuses a path that does not exist,
// staying on the step so the user can fix it.
func TestFilesLocalPathStatAndExpand(t *testing.T) {
	good := filepath.Join(t.TempDir(), "up.txt")
	if err := os.WriteFile(good, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	m := newModel("unused.vps")
	m.files = filesState{step: filesLocal, input: newInput("local path", false)}

	// Missing file: error, stay put.
	m.files.input.SetValue(filepath.Join(t.TempDir(), "nope.txt"))
	m.updateFiles(tea.KeyMsg{Type: tea.KeyEnter})
	if m.pageErr == "" || m.files.step != filesLocal {
		t.Fatalf("missing file: pageErr=%q step=%d, want error and stay on filesLocal", m.pageErr, m.files.step)
	}

	// Existing file: advance to the remote destination step.
	m.pageErr = ""
	m.files.input.SetValue(good)
	m.updateFiles(tea.KeyMsg{Type: tea.KeyEnter})
	if m.files.step != filesRemoteDest || m.files.localPath != good {
		t.Fatalf("existing file: step=%d localPath=%q, want filesRemoteDest with %q", m.files.step, m.files.localPath, good)
	}
}

// A folder stops the wizard at the folder prompt: Cancel goes back to the
// path prompt (path preserved), Zip and upload continues to the destination
// as an archive upload, and Esc also steps back.
func TestFilesFolderPrompt(t *testing.T) {
	dir := t.TempDir()
	m := newModel("unused.vps")
	m.files = filesState{step: filesLocal, input: newInput("local path", false)}

	m.files.input.SetValue(dir)
	m.updateFiles(tea.KeyMsg{Type: tea.KeyEnter})
	if m.files.step != filesFolderAsk || !m.files.folder || m.files.localPath != dir {
		t.Fatalf("folder path: step=%d folder=%v localPath=%q, want filesFolderAsk",
			m.files.step, m.files.folder, m.files.localPath)
	}
	view := m.files.view(m)
	for _, want := range []string{"is a folder", "Zip and upload", "Cancel"} {
		if !strings.Contains(view, want) {
			t.Errorf("folder prompt missing %q:\n%s", want, view)
		}
	}

	// Cancel returns to the path prompt with the folder typed again.
	m.files.folderSel.cursor = 1
	m.updateFiles(tea.KeyMsg{Type: tea.KeyEnter})
	if m.files.step != filesLocal || m.files.folder || m.files.input.Value() != dir {
		t.Fatalf("cancel: step=%d folder=%v value=%q, want filesLocal with the path restored",
			m.files.step, m.files.folder, m.files.input.Value())
	}

	// Reaching the prompt and pressing Esc must also back out, not exit.
	m.files.input.SetValue(dir)
	m.updateFiles(tea.KeyMsg{Type: tea.KeyEnter})
	if !m.filesBack() || m.files.step != filesLocal {
		t.Fatalf("esc on the folder prompt: step=%d, want filesLocal", m.files.step)
	}

	// Zip and upload: destination prompt, folder flag kept.
	m.files.input.SetValue(dir)
	m.updateFiles(tea.KeyMsg{Type: tea.KeyEnter})
	m.files.folderSel.cursor = 0
	m.updateFiles(tea.KeyMsg{Type: tea.KeyEnter})
	if m.files.step != filesRemoteDest || !m.files.folder {
		t.Fatalf("zip: step=%d folder=%v, want filesRemoteDest with folder=true",
			m.files.step, m.files.folder)
	}
}

// The finished zip is carried into the upload half, a stale one is cleaned up
// instead of leaking, and a zip failure lands on the result screen.
func TestFilesTransferZipped(t *testing.T) {
	m := newModel("unused.vps")
	writeArchive := func(name string) *client.FolderArchive {
		t.Helper()
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte("zip"), 0o600); err != nil {
			t.Fatal(err)
		}
		return &client.FolderArchive{Path: p, Name: "proj", Files: 3, Bytes: 10, ZipBytes: 4}
	}

	arc := writeArchive("arc.zip")
	m.files = filesState{step: filesBusy, epoch: 5, folder: true,
		phase: "zipping", progDone: 10, progTotal: 10}
	if _, cmd := m.updateFiles(transferZippedMsg{epoch: 5, arc: arc}); cmd == nil {
		t.Fatal("no upload command scheduled after zipping")
	}
	if m.files.archive != arc || m.files.archFiles != 3 {
		t.Fatalf("archive = %+v files=%d, want it stored for the upload",
			m.files.archive, m.files.archFiles)
	}
	if m.files.phase != "" || m.files.progDone != 0 || m.files.progTotal != 0 {
		t.Fatalf("phase=%q progress=%d/%d, want the bar reset for the upload",
			m.files.phase, m.files.progDone, m.files.progTotal)
	}

	// A late archive from an abandoned attempt must be deleted, not kept.
	stale := writeArchive("stale.zip")
	m.updateFiles(transferZippedMsg{epoch: 4, arc: stale})
	if _, err := os.Stat(stale.Path); !os.IsNotExist(err) {
		t.Errorf("stale archive %s was not removed", stale.Path)
	}

	// Zipping failure: result screen with the reason.
	m.files.epoch = 6
	m.updateFiles(transferZippedMsg{epoch: 6, err: errors.New("permission denied")})
	if m.files.step != filesDone || m.files.err != "permission denied" {
		t.Fatalf("zip failure: step=%d err=%q, want filesDone", m.files.step, m.files.err)
	}
}

// An existing destination folder becomes the discard/merge/replace prompt:
// the archive is still there for a retry, replace is styled red, and discard
// aborts the upload and drops the zip.
func TestFilesConflictDialog(t *testing.T) {
	m := newModel("unused.vps")
	m.width, m.height = 100, 30
	path := filepath.Join(t.TempDir(), "arc.zip")
	if err := os.WriteFile(path, []byte("zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	arc := &client.FolderArchive{Path: path, Name: "proj", Files: 2}
	m.files = filesState{step: filesBusy, epoch: 7, folder: true, upload: true,
		archive: arc, local: "/home/ben/proj", remoteDst: "/srv/proj", remote: "/srv/proj"}

	m.updateFiles(transferDoneMsg{epoch: 7, err: client.ErrDestExists})
	if m.files.step != filesConflict || m.files.conflict.danger != 2 {
		t.Fatalf("step=%d danger=%d, want filesConflict with replace marked dangerous",
			m.files.step, m.files.conflict.danger)
	}
	view := m.files.view(m)
	for _, want := range []string{"already exists", "Discard", "Merge", "Replace"} {
		if !strings.Contains(view, want) {
			t.Errorf("conflict dialog missing %q:\n%s", want, view)
		}
	}
	if !strings.Contains(view, quitStyle.Render("Replace the existing folder")) {
		t.Errorf("replace is not rendered in the danger color:\n%q", view)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("archive removed before the user chose: %v", err)
	}

	// Discard: no server change, back to the destination prompt, zip gone.
	m.updateFiles(tea.KeyMsg{Type: tea.KeyEnter})
	if m.files.step != filesRemoteDest || m.files.archive != nil {
		t.Fatalf("discard: step=%d archive=%v, want filesRemoteDest without an archive",
			m.files.step, m.files.archive)
	}
	if m.files.input.Value() != "/srv/proj" {
		t.Errorf("typed destination = %q, want it restored", m.files.input.Value())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("discard left %s behind", path)
	}
}

// Merge and replace retry the upload from the cached archive under the chosen
// mode — the folder is not zipped a second time.
func TestFilesConflictRetry(t *testing.T) {
	cases := []struct {
		cursor int
		mode   string
	}{{1, "merge"}, {2, "replace"}}
	for _, tc := range cases {
		m := newModel("unused.vps")
		arc := &client.FolderArchive{Path: filepath.Join(t.TempDir(), "arc.zip"), Name: "proj"}
		m.files = filesState{step: filesConflict, epoch: 9, folder: true, archive: arc,
			conflict: newSelect("exists", "Discard", "Merge", "Replace")}
		m.files.conflict.cursor = tc.cursor
		if _, cmd := m.resolveConflict(); cmd == nil {
			t.Fatalf("%s: no retry command", tc.mode)
		}
		if m.files.step != filesBusy {
			t.Fatalf("%s: step=%d, want filesBusy", tc.mode, m.files.step)
		}
		if !strings.Contains(strings.Join(m.files.logs, "\n"), tc.mode) {
			t.Errorf("%s: logs %q do not mention the mode", tc.mode, m.files.logs)
		}
		if m.files.archive != arc {
			t.Errorf("%s: archive dropped before the retry", tc.mode)
		}
	}
}

// A cancelled upload leaves no zipped folder behind: leaving the page and
// restarting the wizard both delete it.
func TestFilesArchiveCleanup(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageFiles
	writeArchive := func() *client.FolderArchive {
		t.Helper()
		p := filepath.Join(t.TempDir(), "arc.zip")
		if err := os.WriteFile(p, []byte("zip"), 0o600); err != nil {
			t.Fatal(err)
		}
		return &client.FolderArchive{Path: p, Name: "proj"}
	}

	arc := writeArchive()
	m.files = filesState{step: filesBusy, archive: arc}
	m.leavePage()
	if m.files.archive != nil {
		t.Error("leavePage kept the archive")
	}
	if _, err := os.Stat(arc.Path); !os.IsNotExist(err) {
		t.Errorf("leavePage left %s behind", arc.Path)
	}

	arc = writeArchive()
	m.files = filesState{step: filesDone, archive: arc}
	m.beginFiles()
	if m.files.archive != nil || m.files.step != filesDir {
		t.Fatalf("beginFiles: step=%d archive=%v, want a fresh wizard", m.files.step, m.files.archive)
	}
	if _, err := os.Stat(arc.Path); !os.IsNotExist(err) {
		t.Errorf("beginFiles left %s behind", arc.Path)
	}
}

// The transfer screen tracks the dial log and byte progress, shows both on
// screen, ignores stale messages from an abandoned transfer, and keeps the
// outcome (bar at 100% or the failure reason) on a result screen.
func TestFilesTransferScreen(t *testing.T) {
	m := newModel("unused.vps")
	m.width, m.height = 100, 30
	m.page = pageFiles
	m.contentFocused = true
	m.files = filesState{step: filesBusy, epoch: 3, upload: true,
		local: "/tmp/a.bin", remote: "/srv/a.bin", started: time.Now(),
		logs: []string{"dialing 10.0.0.1…"}}

	m.updateFiles(transferLogMsg{epoch: 3, text: "grpc unreachable (403); trying wsn…"})
	m.updateFiles(transferProgressMsg{epoch: 3, done: 512, total: 1024})
	if len(m.files.logs) != 2 {
		t.Fatalf("logs = %q, want the dial line plus the failover notice", m.files.logs)
	}
	if m.files.progDone != 512 || m.files.progTotal != 1024 {
		t.Fatalf("progress = %d/%d, want 512/1024", m.files.progDone, m.files.progTotal)
	}
	view := m.files.view(m)
	for _, want := range []string{"dialing 10.0.0.1", "trying wsn", "50%", "512 B", "1.0 KiB"} {
		if !strings.Contains(view, want) {
			t.Errorf("transfer screen missing %q:\n%s", want, view)
		}
	}

	// A message from an abandoned transfer (old epoch) must not move it.
	m.updateFiles(transferProgressMsg{epoch: 2, done: 1024, total: 1024})
	if m.files.progDone != 512 {
		t.Fatalf("stale progress applied: %d", m.files.progDone)
	}

	// Failure: the result screen keeps the reason.
	m.updateFiles(transferDoneMsg{epoch: 3, err: errors.New("all protocols unreachable: 403 forbidden")})
	if m.files.step != filesDone || m.files.err == "" {
		t.Fatalf("after failure: step=%d err=%q, want filesDone with a reason", m.files.step, m.files.err)
	}
	if view := m.files.view(m); !strings.Contains(view, "transfer failed") ||
		!strings.Contains(view, "all protocols unreachable") {
		t.Errorf("failure screen missing the reason:\n%s", view)
	}

	// Success: the bar finalizes at 100% and the sha line appears.
	m.files = filesState{step: filesBusy, epoch: 4, progDone: 10, progTotal: 10,
		started: time.Now(), logs: []string{"dialing x…"}}
	m.updateFiles(transferDoneMsg{epoch: 4})
	if m.files.step != filesDone || m.files.err != "" || m.files.progDone != 10 {
		t.Fatalf("after success: step=%d err=%q done=%d", m.files.step, m.files.err, m.files.progDone)
	}
	if view := m.files.view(m); !strings.Contains(view, "sha256 verified") || !strings.Contains(view, "100%") {
		t.Errorf("success screen missing completion info:\n%s", view)
	}
}

// Esc must not abandon a running transfer; the result screen resets to the
// direction select.
func TestFilesBackDuringTransfer(t *testing.T) {
	m := newModel("unused.vps")
	m.files = filesState{step: filesBusy, upload: true}
	if !m.filesBack() || m.files.step != filesBusy {
		t.Fatalf("esc during transfer: handled=%v step=%d, want swallowed and still busy", true, m.files.step)
	}
	m.files = filesState{step: filesDone, epoch: 1}
	if !m.filesBack() || m.files.step != filesDir {
		t.Fatalf("esc on result: step=%d, want filesDir", m.files.step)
	}
	if m.files.epoch != 2 {
		t.Fatalf("epoch = %d, want bumped to 2 on reset", m.files.epoch)
	}
}

// The progress line fits the requested width and carries percentage, bytes
// and rate; an unknown total degrades to a byte count.
func TestProgressLine(t *testing.T) {
	line := progressLine(50, 100, time.Now().Add(-time.Second), 60)
	if got := lipgloss.Width(line); got > 60 {
		t.Errorf("width = %d, want ≤ 60", got)
	}
	for _, want := range []string{"50%", "50 B", "100 B", "/s"} {
		if !strings.Contains(line, want) {
			t.Errorf("progress line missing %q: %q", want, line)
		}
	}
	line = progressLine(2048, 0, time.Now(), 60)
	if !strings.Contains(line, "2.0 KiB") || strings.Contains(line, "%") {
		t.Errorf("unknown total should show bytes only: %q", line)
	}
}

// The routing decision is a pure function of direction + folder: a
// download must never select a Put (the original bug), and a folder
// download (unreachable in the wizard, no GetArchive on the wire) is an
// explicit unsupported case rather than a silent upload.
func TestTransferCmdKind(t *testing.T) {
	cases := []struct {
		upload, folder bool
		want           transferKind
	}{
		{true, false, transferKindPut},
		{true, true, transferKindPutArchive},
		{false, false, transferKindGet},
		{false, true, transferKindUnsupported},
	}
	for _, tc := range cases {
		if got := transferCmdKind(tc.upload, tc.folder); got != tc.want {
			t.Errorf("transferCmdKind(upload=%v, folder=%v) = %d, want %d",
				tc.upload, tc.folder, got, tc.want)
		}
	}
}

// downloadDest aligns transferPaths' dlDir/basename display path with
// client.Get's semantics: existing directory → the directory (Get joins
// the sanitized offered name under it, landing on the same file);
// missing directory → the full file path (Get fails creating it, as a
// missing parent should).
func TestDownloadDest(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "app.log")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := downloadDest(file); got != dir {
		t.Errorf("downloadDest(existing dir) = %q, want %q", got, dir)
	}
	missing := filepath.Join(t.TempDir(), "nope", "app.log")
	if got := downloadDest(missing); got != missing {
		t.Errorf("downloadDest(missing dir) = %q, want %q", got, missing)
	}
}

// With the client calls swapped for recorders, a download command must
// invoke Get (never Put/PutArchive), an upload command must invoke Put
// (never Get), and both must post their terminal transferDoneMsg.
func TestTransferCmdsInvokeCorrectClientCall(t *testing.T) {
	var puts, gets, archives int
	var gotLocal, gotRemote string
	oldPut, oldGet, oldArc := putFileFn, getFileFn, putArchiveFn
	putFileFn = func(_ context.Context, _ vault.Profile, _ []byte, localPath, remotePath string, _ client.TransferOptions) error {
		puts++
		gotLocal, gotRemote = localPath, remotePath
		return nil
	}
	getFileFn = func(_ context.Context, _ vault.Profile, _ []byte, remotePath, localPath string, _ client.TransferOptions) error {
		gets++
		gotLocal, gotRemote = localPath, remotePath
		return nil
	}
	putArchiveFn = func(_ context.Context, _ vault.Profile, _ []byte, _ *client.FolderArchive, _ string, _ client.ArchiveOptions) error {
		archives++
		return nil
	}
	t.Cleanup(func() { putFileFn, getFileFn, putArchiveFn = oldPut, oldGet, oldArc })

	dir := t.TempDir()
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{ID: "p1", Name: "p1"}}
		d.Settings.DownloadDir = dir
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m.store = st

	m.files.local = filepath.Join(dir, "app.log")
	m.files.remote = "/var/log/app.log"
	m.files.epoch = 11
	if msg := m.downloadCmd(11)(); msg != nil {
		t.Fatalf("downloadCmd returned %T, want nil (outcome via funnel)", msg)
	}
	if gets != 1 || puts != 0 || archives != 0 {
		t.Fatalf("download invoked get=%d put=%d archive=%d, want get=1 only", gets, puts, archives)
	}
	// Get received the download directory (existing), so it joins the
	// sanitized offered basename onto transferPaths' file path.
	if gotLocal != dir || gotRemote != "/var/log/app.log" {
		t.Fatalf("Get args local=%q remote=%q, want (%q, /var/log/app.log)", gotLocal, gotRemote, dir)
	}
	select {
	case msg := <-m.waiting:
		done, ok := msg.(transferDoneMsg)
		if !ok || done.epoch != 11 || done.err != nil {
			t.Fatalf("funnel msg = %#v, want transferDoneMsg{11, nil}", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("download never posted its terminal message")
	}

	m.files.local = "/home/ben/up.txt"
	m.files.remote = "/srv/up.txt"
	if msg := m.uploadCmd(12, client.ConflictRefuse)(); msg != nil {
		t.Fatalf("uploadCmd returned %T, want nil", msg)
	}
	if puts != 1 || gets != 1 || archives != 0 {
		t.Fatalf("upload invoked get=%d put=%d archive=%d, want put=1 (gets unchanged at 1)", gets, puts, archives)
	}
	if gotLocal != "/home/ben/up.txt" || gotRemote != "/srv/up.txt" {
		t.Fatalf("Put args local=%q remote=%q, want (/home/ben/up.txt, /srv/up.txt)", gotLocal, gotRemote)
	}
	select {
	case msg := <-m.waiting:
		done, ok := msg.(transferDoneMsg)
		if !ok || done.epoch != 12 || done.err != nil {
			t.Fatalf("funnel msg = %#v, want transferDoneMsg{12, nil}", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upload never posted its terminal message")
	}
}

// A folder download (defensive: unreachable via the wizard) lands on the
// result screen with a clear reason instead of running any transfer.
func TestStartTransferFolderDownloadUnsupported(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{ID: "p1", Name: "p1"}}
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m.store = st

	m.files.folder = true
	m.files.remoteSrc = "/srv/somedir"
	m.startTransfer(false)
	if m.files.step != filesDone || !strings.Contains(m.files.err, "not supported") {
		t.Fatalf("step=%d err=%q, want filesDone with a not-supported reason", m.files.step, m.files.err)
	}
	if m.files.upload {
		t.Fatal("folder download marked as upload")
	}
}

func TestHumanBytes(t *testing.T) {
	cases := map[int64]string{
		0: "0 B", 1023: "1023 B", 1024: "1.0 KiB",
		1 << 20: "1.0 MiB", 3 << 30: "3.0 GiB",
	}
	for in, want := range cases {
		if got := humanBytes(in); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}
