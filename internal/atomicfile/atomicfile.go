package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
)

// Write writes data to a temp file in path's directory, fsyncs it, renames it
// over path and fsyncs the directory (M-3, M-8).
func Write(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// The rename has landed: the new contents are in place at path. A
	// failing directory sync only weakens crash durability of the dirent,
	// so it is best-effort here — reporting it as an error would tell
	// callers (vault/config saves) the write failed when it succeeded.
	_ = SyncDir(dir)
	return nil
}

// SyncDir fsyncs a directory so a completed rename's dirent is durable.
// No-op on Windows: FlushFileBuffers on a directory handle fails with
// ERROR_ACCESS_DENIED there.
func SyncDir(dir string) error {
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
