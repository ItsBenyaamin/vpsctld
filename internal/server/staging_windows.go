//go:build windows

package server

import "os"

// stagingFlags returns no extra flags on Windows: O_NOFOLLOW has no portable
// equivalent, and symlink attacks against a 0700 user-scoped directory are
// out of the threat model there (mirrors the other _windows stubs).
func stagingFlags() int { return 0 }

// fileOwnedByUs reports whether fi is a regular file owned by the current
// user. Windows uid semantics do not exist, so ownership defaults to true
// behind the 0700-equivalent ACL of the data dir.
func fileOwnedByUs(fi os.FileInfo) bool { return fi.Mode().IsRegular() }
