package tui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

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
