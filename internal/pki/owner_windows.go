//go:build windows

package pki

// checkOwner is a no-op on Windows: POSIX uid semantics do not exist here;
// NTFS ACLs govern access instead (mirrors internal/config/perms_windows.go).
func checkOwner(string) error { return nil }
