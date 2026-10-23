//go:build windows

package vault

import "os"

// acquireLock is a no-op on Windows: vault files sit behind user-scoped ACLs
// by default (plan Task 6 — Windows stub).
func acquireLock(string) (*os.File, error) { return nil, nil }

// releaseLock is the no-op counterpart of acquireLock.
func releaseLock(*os.File) error { return nil }
