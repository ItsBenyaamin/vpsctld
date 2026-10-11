package config

// Modify loads a fresh config under the exclusive lock, applies fn, and saves
// it back — never saves from a startup snapshot. The withLock implementation
// is platform-specific (lock_unix.go / lock_windows.go).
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
