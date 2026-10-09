//go:build windows

package vault

// acquireLock is a no-op on Windows: vault files sit behind user-scoped ACLs
// by default (plan Task 6 — Windows stub returning nil), and os.O_EXCL with
// PID liveness has no portable equivalent here.
func acquireLock(string) error { return nil }

// releaseLock is the no-op counterpart of acquireLock.
func releaseLock(string) error { return nil }
