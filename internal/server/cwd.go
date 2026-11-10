package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Reconnect cwd memory: when a shell cannot be resumed (its park window
// expired, or it was detached), the server reads the dead PTY's working
// directory and files it under Hello.ShellID — that id is stable across the
// client's reconnect attempts, so the replacement bash starts where the old
// one was. It is per-connection-attempt state, never persisted, and bounded in
// both age and count (spec §5.10: in-memory only, lost on restart).
const (
	// shellCwdTTL is how long a remembered directory may be reused: the same
	// order as the client's 10-minute reconnect window.
	shellCwdTTL = 10 * time.Minute
	// shellCwdMax caps the memo so a hostile or buggy client cannot grow it
	// without bound by reconnecting with ever-new ids.
	shellCwdMax = 64
)

type shellCwdEntry struct {
	dir string
	at  time.Time
}

// rememberShellCwd files the directory a dropped shell was in. Expired
// entries are purged first; when the memo is full the oldest entry goes.
func (c *Core) rememberShellCwd(id, dir string) {
	if id == "" || dir == "" {
		return
	}
	now := time.Now()
	c.cwdMu.Lock()
	defer c.cwdMu.Unlock()
	if c.cwdMemo == nil {
		c.cwdMemo = make(map[string]shellCwdEntry, 8)
	}
	for k, e := range c.cwdMemo {
		if now.Sub(e.at) > shellCwdTTL {
			delete(c.cwdMemo, k)
		}
	}
	for len(c.cwdMemo) >= shellCwdMax {
		oldest, oldestAt := "", time.Time{}
		for k, e := range c.cwdMemo {
			if oldest == "" || e.at.Before(oldestAt) {
				oldest, oldestAt = k, e.at
			}
		}
		delete(c.cwdMemo, oldest)
	}
	c.cwdMemo[id] = shellCwdEntry{dir: dir, at: now}
}

// resumeShellCwd returns the remembered directory for id, or "" when there is
// none, it expired, or it is no longer a usable directory. The entry is kept
// (not consumed): every reconnect attempt in the same shell may need it, and
// the TTL bounds it either way.
func (c *Core) resumeShellCwd(id string) string {
	if id == "" {
		return ""
	}
	c.cwdMu.Lock()
	e, ok := c.cwdMemo[id]
	if ok && time.Since(e.at) > shellCwdTTL {
		delete(c.cwdMemo, id)
		ok = false
	}
	c.cwdMu.Unlock()
	if !ok || !usableShellDir(e.dir) {
		return ""
	}
	return e.dir
}

// usableShellDir reports whether dir may be used as a shell's working
// directory. The path always comes from the kernel, but it can still be gone,
// unmounted, or unreadable by the time the client reconnects — in every such
// case the shell simply starts in its default directory.
func usableShellDir(dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) || strings.ContainsRune(dir, 0) {
		return false
	}
	fi, err := os.Stat(dir)
	return err == nil && fi.IsDir()
}

// processCwd reads the working directory of a live child process, or ""
// when it cannot be read (already exited, or unsupported platform).
func processCwd(cmd *exec.Cmd) string {
	if cmd == nil || cmd.Process == nil {
		return ""
	}
	return readProcCwd(cmd.Process.Pid)
}
