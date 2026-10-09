//go:build !windows

package vault

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// acquireLock creates <vault>.lock with O_CREATE|O_EXCL containing our PID.
// An existing lock held by a live process → ErrLocked; a stale lock (dead
// PID) is broken and creation retried once.
func acquireLock(vaultPath string) error {
	lockPath := vaultPath + ".lock"
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_, werr := f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
			if cerr := f.Close(); werr == nil {
				werr = cerr
			}
			if werr != nil {
				_ = os.Remove(lockPath)
				return werr
			}
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		if !staleLock(lockPath) {
			return ErrLocked
		}
		if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return ErrLocked
}

// staleLock reports whether the lockfile's owner PID is dead (or unreadable).
func staleLock(lockPath string) bool {
	b, err := os.ReadFile(lockPath)
	if err != nil {
		return true // vanished mid-race: treat as breakable
	}
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return true // crash mid-create: empty lock is breakable
	}
	pid, err := strconv.Atoi(trimmed)
	if err != nil || pid <= 0 {
		return false // garbage content: refuse to guess, keep the lock
	}
	err = syscall.Kill(pid, 0)
	return errors.Is(err, syscall.ESRCH) // ESRCH: no such process
}

// releaseLock removes <vault>.lock if it is still ours.
func releaseLock(vaultPath string) error {
	lockPath := vaultPath + ".lock"
	b, err := os.ReadFile(lockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(string(b)) != strconv.Itoa(os.Getpid()) {
		return nil // someone else's lock (ours was broken) — leave it alone
	}
	return os.Remove(lockPath)
}
