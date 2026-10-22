//go:build windows

package client

import "os"

// OpenPrivateFile has no O_NOFOLLOW equivalent on Windows; keep the same
// owner-only intent by opening normally and re-applying the mode.
func OpenPrivateFile(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
