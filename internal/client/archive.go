package client

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// ConflictMode is what a folder upload does when the destination folder
// already exists on the server. The zero value refuses (ErrDestExists) so
// the caller can ask the user before anything is overwritten.
type ConflictMode string

const (
	ConflictRefuse  ConflictMode = ""
	ConflictMerge   ConflictMode = "merge"   // add/overwrite entries, keep extras
	ConflictReplace ConflictMode = "replace" // swap the whole folder
)

// FolderArchive is a folder zipped to a local temp file, ready to upload.
// Name is the folder's base name: the server appends it when the destination
// names a directory, cp-style.
type FolderArchive struct {
	Path     string // temp .zip (0600)
	Name     string
	Files    int   // regular files packed
	Dirs     int   // directories packed
	Bytes    int64 // uncompressed payload bytes
	ZipBytes int64
}

// Close removes the temporary archive.
func (a *FolderArchive) Close() error {
	if a == nil || a.Path == "" {
		return nil
	}
	return os.Remove(a.Path)
}

// ZipOptions tunes ZipFolder.
type ZipOptions struct {
	// Progress reports uncompressed bytes packed so far against the folder's
	// total regular-file size.
	Progress Progress
	// Notice receives one line per entry that was skipped and why (symlink
	// out of the tree, socket, FIFO…). Optional.
	Notice func(string)
}

// FolderTooBigError reports an entry that does not fit the caller's budget.
type FolderTooBigError struct {
	Rel   string
	Bytes int64
}

func (e *FolderTooBigError) Error() string {
	return fmt.Sprintf("%s is too large to archive (%d bytes)", e.Rel, e.Bytes)
}

// ZipFolder packs dir into a temporary zip for upload. Files are stored
// under their path relative to dir, directories (including empty ones) keep
// their entries, and permission bits + mtimes are preserved. Symlinks are
// followed only when they resolve to a regular file INSIDE dir; anything
// else (dangling links, links out of the tree, sockets, FIFOs, devices) is
// skipped with a notice instead of failing the upload.
func ZipFolder(ctx context.Context, dir string, opts ZipOptions) (*FolderArchive, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, errors.New("not a folder — refused")
	}
	name := filepath.Base(root)
	if name == "." || name == string(filepath.Separator) || name == "" {
		return nil, errors.New("pick a folder, not a filesystem root")
	}
	// First pass: the payload size, so progress has a real total.
	total, err := folderPayloadSize(root)
	if err != nil {
		return nil, err
	}

	tmp, err := os.CreateTemp("", "vpsctl-*.zip")
	if err != nil {
		return nil, err
	}
	arc := &FolderArchive{Path: tmp.Name(), Name: name, Bytes: total}
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(arc.Path)
	}

	zw := zip.NewWriter(tmp)
	var done int64
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		zipName := filepath.ToSlash(rel)
		openPath := path
		switch {
		case d.IsDir():
			hdr := &zip.FileHeader{Name: zipName + "/", Method: zip.Store}
			hdr.SetMode(info.Mode().Perm() | os.ModeDir)
			hdr.Modified = info.ModTime()
			if _, err := zw.CreateHeader(hdr); err != nil {
				return err
			}
			arc.Dirs++
			return nil
		case info.Mode().IsRegular():
			// fall through to the copy below
		case info.Mode()&os.ModeSymlink != 0:
			target, terr := filepath.EvalSymlinks(path)
			if terr != nil || !insideRoot(root, target) {
				noticef(opts.Notice, "skipped symlink %s (points outside the folder)", zipName)
				return nil
			}
			st, serr := os.Stat(target)
			if serr != nil || !st.Mode().IsRegular() {
				noticef(opts.Notice, "skipped symlink %s (not a regular file)", zipName)
				return nil
			}
			info = st
			openPath = target // read through the resolved path, not the link
		default:
			noticef(opts.Notice, "skipped %s (not a regular file)", zipName)
			return nil
		}

		hdr := &zip.FileHeader{Name: zipName, Method: zip.Deflate}
		hdr.SetMode(info.Mode().Perm())
		hdr.Modified = info.ModTime()
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		src, err := os.Open(openPath)
		if err != nil {
			return err
		}
		_, err = copyWithProgress(ctx, w, src, func(n int64) {
			done += n
			if opts.Progress != nil {
				opts.Progress(done, total)
			}
		})
		_ = src.Close()
		if err != nil {
			return err
		}
		arc.Files++
		return nil
	})
	if err == nil {
		err = zw.Close()
	} else {
		_ = zw.Close()
	}
	if err != nil {
		cleanup()
		return nil, err
	}
	st, err := tmp.Stat()
	if err != nil {
		cleanup()
		return nil, err
	}
	arc.ZipBytes = st.Size()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(arc.Path)
		return nil, err
	}
	if opts.Progress != nil {
		opts.Progress(total, total)
	}
	return arc, nil
}

// folderPayloadSize sums the bytes a zip of root will carry: regular files,
// plus symlinks that will be dereferenced. Entries that will be skipped are
// counted as zero so the progress total matches the bytes actually packed.
func folderPayloadSize(root string) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			total += info.Size()
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, terr := filepath.EvalSymlinks(path)
			if terr == nil && insideRoot(root, target) {
				if st, serr := os.Stat(target); serr == nil && st.Mode().IsRegular() {
					total += st.Size()
				}
			}
		}
		return nil
	})
	return total, err
}

// insideRoot reports whether target is root or sits below it.
func insideRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// copyWithProgress copies src to w in chunks, reporting each write, and
// honors ctx between chunks.
func copyWithProgress(ctx context.Context, w io.Writer, src io.Reader, report func(int64)) (int64, error) {
	buf := make([]byte, protocol.FileChunkSize)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return total, werr
			}
			total += int64(n)
			if report != nil {
				report(int64(n))
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

func noticef(notice func(string), format string, args ...any) {
	if notice != nil {
		notice(fmt.Sprintf(format, args...))
	}
}

// ArchiveOptions tunes PutArchive: transfer progress/log plus the conflict
// policy for an existing destination folder.
type ArchiveOptions struct {
	TransferOptions
	Mode ConflictMode
}

// PutArchive uploads a folder archive and lets the server extract it under
// remotePath (cp semantics: a directory there takes the folder's name). The
// upload inherits Put's resume, SHA verification and failover behavior. With
// Mode == ConflictRefuse an existing destination folder yields ErrDestExists
// before any payload is sent, so the caller can prompt and retry.
func PutArchive(ctx context.Context, p vault.Profile, verifier []byte,
	arc *FolderArchive, remotePath string, opts ArchiveOptions) error {
	if arc == nil || arc.Path == "" {
		return errors.New("no archive to upload")
	}
	f, err := os.Open(arc.Path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return putStream(ctx, p, verifier, f, arc.ZipBytes, arc.Name, remotePath,
		true, string(opts.Mode), opts.TransferOptions)
}
