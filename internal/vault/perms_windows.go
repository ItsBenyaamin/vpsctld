//go:build windows

package vault

import "os"

// checkPerms is a no-op on Windows: NTFS ACLs are user-scoped by default, so
// there is no group/world bit to refuse (plan Task 6).
func checkPerms(string, os.FileInfo) error { return nil }
