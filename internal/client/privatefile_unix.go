//go:build unix

package client

import (
	"os"
	"syscall"
)

// OpenPrivateFile opens a local file without following a symlink and forces
// owner-only permissions, including on an existing file whose mode was wider.
func OpenPrivateFile(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
