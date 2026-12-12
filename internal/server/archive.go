package server

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Folder-upload verdicts and guards.
const (
	// msgDestExists is a stable wire string: client.ErrDestExists maps to it
	// so the TUI can offer merge/replace instead of showing a dead end.
	msgDestExists      = "destination already exists"
	msgArchiveTooLarge = "archive too large"
	msgBadArchive      = "invalid archive — refused"
	// maxZipEntries bounds inode creation from a hostile archive (the size
	// cap alone would still allow millions of empty files).
	maxZipEntries = 200_000
)

// zipTarget resolves an unzip destination the way cp treats a folder: a
// trailing slash or an existing directory names the parent, so the uploaded
// folder's own name is appended; anything else is the folder path itself.
func zipTarget(name, offered string) (string, error) {
	p := expandRemotePath(name)
	dir := strings.HasSuffix(p, "/")
	if !dir {
		if fi, err := os.Lstat(p); err == nil && fi.IsDir() {
			dir = true
		}
	}
	if !dir {
		return filepath.Clean(p), nil
	}
	base := safeBase(offered)
	if base == "" {
		return "", errors.New("destination is a directory — add a folder name")
	}
	return filepath.Join(p, base), nil
}

// zipDestination reports whether dest may be written under mode. It runs
// before the offer ack, so a conflict costs no uploaded bytes.
func zipDestination(dest, mode string) error {
	fi, err := os.Lstat(dest)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // a fresh folder — no conflict
	}
	if err != nil {
		return errors.New("cannot check destination")
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("destination is not a folder — refused")
	}
	switch mode {
	case "merge", "replace":
		return nil // the caller chose what happens to the existing tree
	default:
		return errors.New(msgDestExists)
	}
}

// extractZip unpacks archive into dest under mode ("" refuse, "merge",
// "replace") and returns the number of files written. Entries are
// validated before touching the filesystem — absolute paths and ".."
// escapes are refused (zip-slip), symlinks and special files are refused —
// and the total uncompressed size is capped (zip-bomb). Extraction lands in
// a hidden sibling directory first, so dest is never half-written.
func extractZip(ctx context.Context, archive, dest, mode string, maxBytes int64) (int, error) {
	parent := filepath.Dir(dest)
	if fi, err := os.Stat(parent); err != nil || !fi.IsDir() {
		return 0, errors.New("destination folder does not exist")
	}
	existing := false
	if fi, err := os.Lstat(dest); err == nil {
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return 0, errors.New("destination is not a folder — refused")
		}
		existing = true
		switch mode {
		case "merge", "replace":
		default:
			return 0, errors.New(msgDestExists)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, errors.New("cannot check destination")
	}

	// N9: the replace backup is a DETERMINISTIC sibling of dest (below),
	// so a crash between the two renames leaves a known path the next
	// replace can clear. Clearing it here — at entry, in replace mode
	// only — is safe under the daemon's single-session invariant:
	// extractZip only runs inside the one active session slot, so no
	// concurrent in-process extractZip can be between its renames (the
	// window sweeping a random .old could otherwise hit). Two daemons
	// extracting to the same dest concurrently are out of scope.
	// Sweeping arbitrary .vpsctl-unzip-* staging dirs is deliberately
	// NOT done for the same reason in reverse: a staging dir owned by
	// another process must never be deleted mid-flight.
	oldDest := dest + ".vpsctl-old"
	if mode == "replace" {
		if err := os.RemoveAll(oldDest); err != nil {
			return 0, errors.New("cannot replace existing folder")
		}
	}

	tmp, err := os.MkdirTemp(parent, ".vpsctl-unzip-*")
	if err != nil {
		return 0, errors.New("cannot create destination folder")
	}
	defer func() { _ = os.RemoveAll(tmp) }() // no-op once renamed into place

	n, err := unpackZip(ctx, archive, tmp, maxBytes)
	if err != nil {
		return 0, err
	}

	switch {
	case !existing:
		if err := os.Rename(tmp, dest); err != nil {
			if errors.Is(err, fs.ErrExist) || errors.Is(err, fs.ErrPermission) {
				return 0, errors.New(msgDestExists)
			}
			return 0, errors.New("cannot create destination folder")
		}
	case mode == "replace":
		// oldDest was pre-cleaned at entry (N9): the previous tmp+".old"
		// here was dead code — tmp is a fresh MkdirTemp, so tmp+".old"
		// could never pre-exist — and a crash still orphaned the renamed
		// tree under a random name nobody could find again.
		old := oldDest
		if err := os.Rename(dest, old); err != nil {
			return 0, errors.New("cannot replace existing folder")
		}
		if err := os.Rename(tmp, dest); err != nil {
			_ = os.Rename(old, dest) // put the old tree back
			return 0, errors.New("cannot replace existing folder")
		}
		if err := os.RemoveAll(old); err != nil {
			log.Printf("unzip: could not remove %s: %v", old, err)
		}
	default: // merge
		if err := mergeTree(tmp, dest); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// unpackZip writes every entry of archive below root, enforcing the archive
// guards and the uncompressed-size cap as it goes.
func unpackZip(ctx context.Context, archive, root string, maxBytes int64) (int, error) {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return 0, errors.New(msgBadArchive)
	}
	defer func() { _ = zr.Close() }()

	var total int64
	var extracted int
	for i, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if i >= maxZipEntries {
			return 0, errors.New("archive has too many entries — refused")
		}
		rel, err := zipEntryPath(f.Name)
		if err != nil {
			return 0, err
		}
		mode := f.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			return 0, errors.New("archive contains a symlink — refused")
		case mode.IsDir():
			if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
				return 0, errors.New("cannot write folder")
			}
			continue
		case mode != 0 && !mode.IsRegular():
			return 0, errors.New("archive contains a special file — refused")
		}

		out := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return 0, errors.New("cannot write folder")
		}
		written, err := unpackEntry(ctx, f, out, maxBytes-total)
		if err != nil {
			return 0, err
		}
		total += written
		extracted++
	}
	return extracted, nil
}

// unpackEntry writes one file entry, capping it at remaining+1 bytes so a
// lying header cannot exceed the archive budget. The file starts 0600 and
// only gets its archive mode once it is complete.
func unpackEntry(ctx context.Context, f *zip.File, out string, remaining int64) (int64, error) {
	if remaining < 0 {
		return 0, errors.New(msgArchiveTooLarge)
	}
	rc, err := f.Open()
	if err != nil {
		return 0, errors.New(msgBadArchive)
	}
	defer func() { _ = rc.Close() }()
	dst, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, errors.New("cannot write file")
	}
	n, err := io.CopyN(dst, ctxReader{ctx: ctx, r: rc}, remaining+1)
	if cerr := dst.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil && !errors.Is(err, io.EOF) {
		_ = os.Remove(out)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return 0, err
		}
		return 0, errors.New("cannot write file")
	}
	if n > remaining {
		_ = os.Remove(out)
		return 0, errors.New(msgArchiveTooLarge)
	}
	perm := f.Mode().Perm()
	if perm == 0 {
		perm = 0o644 // archives made on Windows carry no mode
	}
	if err := os.Chmod(out, perm); err != nil {
		_ = os.Remove(out)
		return 0, errors.New("cannot write file")
	}
	return n, nil
}

// mergeTree moves the extracted tree at src into the existing folder dst:
// directories are created (never through a symlink), files replace colliding
// ones atomically, and extra files already in dst are left alone.
func mergeTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			return ensureDir(dst, rel)
		}
		if err := ensureDir(dst, filepath.Dir(rel)); err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		if fi, lerr := os.Lstat(out); lerr == nil && fi.IsDir() {
			return errors.New("destination has a folder where the archive has a file — refused")
		}
		// Rename replaces a colliding file (or symlink) itself — it never
		// writes through the destination entry.
		if err := os.Rename(p, out); err != nil {
			return errors.New("cannot write file")
		}
		return nil
	})
}

// ensureDir creates rel below root one component at a time, refusing to
// traverse a symlink or a non-directory already sitting in the way.
func ensureDir(root, rel string) error {
	if rel == "." || rel == "" {
		return nil
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		switch {
		case err == nil && fi.IsDir():
			continue
		case err == nil:
			return errors.New("destination has a non-folder in the way — refused")
		case errors.Is(err, fs.ErrNotExist):
			if err := os.Mkdir(cur, 0o755); err != nil {
				return errors.New("cannot write folder")
			}
		default:
			return errors.New("cannot write folder")
		}
	}
	return nil
}

// zipEntryPath validates one archive entry name and returns it as a local
// relative path. Anything that is absolute or escapes the extraction root is
// refused (zip-slip), including Windows-authored "..\" spellings.
func zipEntryPath(name string) (string, error) {
	name = strings.TrimSuffix(name, "/")
	if name == "" || strings.ContainsRune(name, 0) {
		return "", errors.New("archive has an invalid entry — refused")
	}
	if strings.ContainsRune(name, '\\') {
		return "", errors.New("archive has an invalid entry — refused")
	}
	if path.IsAbs(name) || filepath.IsAbs(name) {
		return "", errors.New("archive entry escapes the destination — refused")
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("archive entry escapes the destination — refused")
	}
	if strings.ContainsRune(strings.SplitN(clean, "/", 2)[0], ':') {
		return "", errors.New("archive has an invalid entry — refused")
	}
	return filepath.FromSlash(clean), nil
}

// ctxReader aborts a long copy when the session is cancelled.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
