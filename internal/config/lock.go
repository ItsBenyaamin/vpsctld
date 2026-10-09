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

// Modify loads a fresh config under the exclusive lock, applies fn, and saves
// it back — never saves from a startup snapshot.
func Modify(dir string, fn func(s *Server) error) error {
	return withLock(dir, func() error {
		s, err := loadNoPerms(dir)
		if err != nil {
			return err
		}
		if err := fn(s); err != nil {
			return err
		}
		return s.Save(dir)
	})
}

// WithLock exposes the exclusive config lock to callers (e.g. pki.Init)
// that write several files in one critical section.
func WithLock(dir string, fn func() error) error { return withLock(dir, fn) }
