//go:build !linux

package server

// readProcCwd is Linux-only (/proc/<pid>/cwd). Elsewhere a reconnected shell
// simply starts in its default directory — the feature is inert, never an
// error.
func readProcCwd(int) string { return "" }
