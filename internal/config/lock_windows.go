//go:build windows

package config

// withLock is a no-op on Windows: advisory POSIX locks (flock) have no
// portable equivalent here, and the mutating tooling targets a Linux systemd
// VPS install (spec §5.4). Mutation serialization on Windows relies on the
// single-user ACL model instead.
func withLock(_ string, fn func() error) error { return fn() }
