//go:build !windows

package vault

import (
	"errors"
	"os"
	"syscall"
)

// acquireLock flocks <vault>.lock non-blocking. A held lock → ErrLocked;
// the kernel drops it automatically when the owner dies, so no stale-PID
// bookkeeping is needed.
func acquireLock(vaultPath string) (*os.File, error) {
	f, err := os.OpenFile(vaultPath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return f, nil
}

// releaseLock closes the fd, which releases the flock.
func releaseLock(f *os.File) error {
	if f == nil {
		return nil
	}
	return f.Close()
}
