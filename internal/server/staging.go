package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
)

// Staging-open messages shared by both platform halves.
const (
	msgStagingRefused = "staging file already exists — refused"
	msgStagingFailed  = "cannot open staging file"
)

// openStagingFile opens the put staging file `<target>.part` and returns the
// file plus the effective resume offset (the size of usable existing data, 0
// for a fresh file). Only a regular file WE own is a resume base; anything
// else — a symlink (O_NOFOLLOW fails the open with ELOOP), a foreign-owned
// file, or a fresh path — creates through O_EXCL or is refused (M-8: the
// fd-level fstat is the only authoritative check; no pre-open Lstat window).
// Caller owns the returned file and must Close it.
func openStagingFile(part string) (*os.File, int64, error) {
	f, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE|os.O_EXCL|stagingFlags(), 0o600)
	if err == nil {
		// Fresh file: resume offset 0.
		return f, 0, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		// Includes ELOOP (O_NOFOLLOW on a symlink) — never followed.
		return nil, 0, fmt.Errorf("%s", msgStagingFailed)
	}
	// Exists: open WITHOUT O_EXCL (still O_NOFOLLOW), then authorize the fd.
	f, err = os.OpenFile(part, os.O_RDWR|stagingFlags(), 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("%s", msgStagingRefused)
	}
	fi, err := f.Stat()
	if err != nil || !fileOwnedByUs(fi) {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%s", msgStagingRefused)
	}
	return f, fi.Size(), nil
}

// syncRenameDir fsyncs the directory receiving a rename so the dirent
// update is durable (M-8). No-op on Windows: FlushFileBuffers on a directory
// handle fails with ERROR_ACCESS_DENIED there (review #3).
func syncRenameDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
