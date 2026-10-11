//go:build !windows

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// withLock runs fn while holding an exclusive flock on dir/config.lock.
// Every mutating operation (revoke, renew, enroll, init) must go through this
// so a running daemon's read-modify-write can never resurrect a revoked
// device (C3, spec §5.10 config-reload rule).
func withLock(dir string, fn func() error) error {
	f, err := os.OpenFile(filepath.Join(dir, "config.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("config lock: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck
	return fn()
}
