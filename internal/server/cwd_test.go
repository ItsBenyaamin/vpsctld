package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpscontroller/internal/protocol"
)

// The memo stores a directory per shell id, expires it, and never grows past
// its cap (oldest evicted).
func TestShellCwdMemo(t *testing.T) {
	c := &Core{cwdMemo: make(map[string]shellCwdEntry)}
	dir := t.TempDir()
	c.rememberShellCwd("a", dir)
	if got := c.resumeShellCwd("a"); got != dir {
		t.Fatalf("resume = %q, want %q", got, dir)
	}
	if got := c.resumeShellCwd(""); got != "" {
		t.Fatalf("empty id = %q, want none", got)
	}
	if got := c.resumeShellCwd("unknown"); got != "" {
		t.Fatalf("unknown id = %q, want none", got)
	}

	// Expired entries are refused and dropped.
	c.cwdMemo["old"] = shellCwdEntry{dir: dir, at: time.Now().Add(-shellCwdTTL - time.Minute)}
	if got := c.resumeShellCwd("old"); got != "" {
		t.Fatalf("expired = %q, want none", got)
	}
	if _, ok := c.cwdMemo["old"]; ok {
		t.Error("expired entry was not dropped")
	}

	// A directory that is gone (or is a file) is refused even when remembered.
	c.rememberShellCwd("gone", filepath.Join(dir, "missing"))
	if got := c.resumeShellCwd("gone"); got != "" {
		t.Fatalf("missing dir = %q, want none", got)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.rememberShellCwd("file", file)
	if got := c.resumeShellCwd("file"); got != "" {
		t.Fatalf("non-dir = %q, want none", got)
	}

	// The cap evicts the oldest entry, not the newest.
	c = &Core{cwdMemo: make(map[string]shellCwdEntry)}
	base := time.Now().Add(-time.Hour)
	for i := 0; i < shellCwdMax; i++ {
		c.cwdMemo["id"+string(rune('a'+i))] = shellCwdEntry{dir: dir, at: base.Add(time.Duration(i) * time.Second)}
	}
	first := "id" + string(rune('a'))
	c.rememberShellCwd("fresh", dir)
	if len(c.cwdMemo) > shellCwdMax {
		t.Fatalf("memo grew to %d, want <= %d", len(c.cwdMemo), shellCwdMax)
	}
	if _, ok := c.cwdMemo[first]; ok {
		t.Error("oldest entry was not evicted")
	}
	if _, ok := c.cwdMemo["fresh"]; !ok {
		t.Error("fresh entry was not stored")
	}
}

// processCwd reads a live process's directory — our own is known.
func TestProcessCwd(t *testing.T) {
	want, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	got := processCwd(&exec.Cmd{Process: &os.Process{Pid: os.Getpid()}})
	if got != want {
		t.Fatalf("processCwd(self) = %q, want %q", got, want)
	}
	if got := processCwd(nil); got != "" {
		t.Fatalf("processCwd(nil) = %q, want none", got)
	}
	if got := processCwd(&exec.Cmd{}); got != "" {
		t.Fatalf("processCwd(unstarted) = %q, want none", got)
	}
}

// A dropped shell's directory is restored for the reconnect that carries the
// same ShellID, and a different shell (new id) still starts in the default
// directory.
func TestShellResumesWorkingDirectory(t *testing.T) {
	c, dev := testCore(t)
	meta := ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub}
	dir := t.TempDir()

	// First shell: move there and prove it with a marker, then drop the
	// connection so the server files the cwd.
	cli, done := startConn(c, meta)
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24, ShellID: "resume-me"})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}
	writeStdin(t, cli, "cd "+dir+" && touch marker\n")
	waitForFile(t, filepath.Join(dir, "marker"))
	_ = cli.Close()
	<-done // teardown finished: the cwd is remembered

	// The reconnect: same id → same directory.
	cli2, done2 := startConn(c, meta)
	challenge(t, cli2)
	hello(t, cli2, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24, ShellID: "resume-me"})
	if typ, _ := readFrameT(t, cli2); typ != protocol.TypeAck {
		t.Fatalf("reconnect: want Ack, got %#02x", typ)
	}
	out := filepath.Join(t.TempDir(), "pwd.txt")
	writeStdin(t, cli2, "pwd > "+out+"\n")
	waitForFile(t, out)
	if b, err := os.ReadFile(out); err != nil || strings.TrimSpace(string(b)) != dir {
		t.Fatalf("resumed pwd = %q, %v, want %q", b, err, dir)
	}
	_ = cli2.Close()
	<-done2

	// A brand-new shell (different ShellID) must not inherit that directory.
	cli3, done3 := startConn(c, meta)
	challenge(t, cli3)
	hello(t, cli3, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24, ShellID: "brand-new"})
	if typ, _ := readFrameT(t, cli3); typ != protocol.TypeAck {
		t.Fatalf("new shell: want Ack, got %#02x", typ)
	}
	out2 := filepath.Join(t.TempDir(), "pwd2.txt")
	writeStdin(t, cli3, "pwd > "+out2+"\n")
	waitForFile(t, out2)
	if b, err := os.ReadFile(out2); err != nil || strings.TrimSpace(string(b)) == dir {
		t.Fatalf("fresh shell started in %q (the previous shell's dir), want the default", b)
	}
	_ = cli3.Close()
	<-done3
}

// waitForFile polls until path exists, failing the test after a few seconds.
func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", path)
}
