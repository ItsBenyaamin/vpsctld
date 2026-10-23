//go:build windows

package config

// CheckDataDirOwner is a no-op on Windows: the data-dir owner check relies on
// POSIX uid semantics that do not exist here; NTFS ACLs govern access instead
// (mirrors internal/vault/perms_windows.go).
func CheckDataDirOwner(string) error { return nil }
