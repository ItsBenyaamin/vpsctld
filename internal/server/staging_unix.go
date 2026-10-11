//go:build !windows

package server

import (
	"syscall"

	"os"
)

// stagingFlags returns the platform-specific open flags protecting the
// staging file from symlink following (M-8).
func stagingFlags() int { return syscall.O_NOFOLLOW }

// fileOwnedByUs reports whether fi is a regular file owned by our euid.
// Windows check lives in staging_windows.go.
func fileOwnedByUs(fi os.FileInfo) bool {
	if !fi.Mode().IsRegular() {
		return false
	}
	sys, ok := fi.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == uint32(os.Geteuid())
}
