package tui

import (
	"os"
	"path/filepath"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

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
