package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vpscontroller/internal/atomicfile"
	"vpscontroller/internal/config"
	"vpscontroller/internal/protocol"
)

// transferFrameTimeout bounds one frame read/write while a transfer streams.
// A client that vanishes mid-upload leaves the daemon blocked in Read with no
// data; the idle watchdog only fires on writes, so without this the single
// session slot stays taken until the ten-minute idle close. Every chunk
// re-arms it, so it only fires when the path genuinely stops delivering.
//
// It must stay BELOW the client's per-chunk bound (client transferStall,
// 30s): the client abandons a stalled chunk and reconnects almost at once,
// and if this daemon still held the slot the resume would be refused as
// "server busy". Giving up first frees the slot before the retry arrives.
// A variable so tests can shrink it.
var transferFrameTimeout = 20 * time.Second

// transferFail is the transfer refusal exit: the session's single Error
// frame plus TypeExit(1) — a completed op (spec §5.7).
func (s session) transferFail(msg string) error {
	return s.fail(msg, 1)
}

// expandRemotePath resolves a leading "~" the way a shell would: the daemon
// account's home directory. "~user" is left alone — only this account's
// home is knowable. Transfer paths arrive verbatim from the client, so
// without this "~/notes.txt" created a literal "~" directory.
func expandRemotePath(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	if p == "~" {
		return home
	}
	return filepath.Join(home, p[2:])
}

// putTarget applies cp semantics to a put destination: a path naming an
// existing directory takes the offered file name, so both "/root/somedir"
// and "/root/somedir/" land the upload inside it. Anything else is used
// verbatim — an explicit filename always wins. Lstat (not Stat) is
// deliberate: a symlink is never treated as a directory, so a planted link
// cannot redirect the write, and the target guard below refuses it.
func putTarget(name, offered string) (string, error) {
	p := expandRemotePath(name)
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() {
		return p, nil
	}
	base := safeBase(offered)
	if base == "" {
		return "", errors.New("destination is a directory — add a filename")
	}
	return filepath.Join(p, base), nil
}

// safeBase is the offered name reduced to a single path component, or "" when
// nothing safe is left.
func safeBase(offered string) string {
	base := filepath.Base(filepath.FromSlash(offered))
	if base == "." || base == ".." || base == string(filepath.Separator) {
		return ""
	}
	return base
}

// handlePut receives the local file onto h.Name with stateless resume
// (spec §5.7, H6/M7): size cap + regular-file target guards, staging at
// `<target>.part` (O_EXCL fresh / verified resume, 0600, never through a
// symlink), whole-file SHA-256 checked against FileDone, atomic rename.
// With Hello.Unzip the payload is a folder archive: the destination resolves
// cp-style, the conflict policy is applied before the offer is acked, the
// archive stages at `<folder>.zip`, and it is extracted (then deleted) after
// the SHA check.
func (c *Core) handlePut(cc connCtx) error {
	s := newSession(cc)
	h := s.h
	var offer protocol.Offer
	if err := protocol.ReadJSON(s.rw, protocol.TypeFileOffer, &offer); err != nil {
		return err // client vanished or broke framing — no frames owed
	}
	live, err := config.Load(c.dataDir)
	if err != nil {
		return err
	}
	if h.Size > live.MaxTransferBytes || offer.Size > live.MaxTransferBytes {
		return s.transferFail("file too large")
	}
	if h.Name == "" || offer.Size < 0 || offer.Offset < 0 || offer.Offset > offer.Size {
		return s.transferFail("invalid transfer request")
	}
	var target string
	if h.Unzip {
		target, err = zipTarget(h.Name, offer.Name)
		if err == nil {
			err = zipDestination(target, h.ZipMode)
		}
		if err == nil {
			// Report a missing parent here, before the ack, rather than as a
			// staging failure once the client has started uploading.
			if fi, serr := os.Stat(filepath.Dir(target)); serr != nil || !fi.IsDir() {
				err = errors.New("destination folder does not exist")
			}
		}
	} else {
		target, err = putTarget(h.Name, offer.Name)
	}
	if err != nil {
		return s.transferFail(err.Error())
	}
	// A folder archive is staged next to its destination under a reserved
	// name (never `<dest>.zip`, which could be a real file of the user's that
	// the resume/rename dance would overwrite and delete): the resume
	// machinery is unchanged, and the archive disappears after extraction.
	// Plain puts stage at the target itself.
	staging := target
	if h.Unzip {
		staging = target + ".vpsctl-archive"
	} else {
		// Target guard: an existing target must be a regular file — never a
		// symlink, device, or FIFO; a missing target is a new path (spec §5.7).
		if fi, err := os.Lstat(target); err == nil {
			if !fi.Mode().IsRegular() {
				return s.transferFail("not a regular file — refused")
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return s.transferFail("not a regular file — refused")
		}
	}

	// Staging: open FIRST, then fstat the resulting fd (M-8: the previous
	// Lstat→OpenFile pair was a TOCTOU window — the fd check is the only
	// authoritative one). A good existing .part (regular file we own) is the
	// resume base; anything else (symlink — O_NOFOLLOW makes the open fail
	// with ELOOP, foreign owner, missing) wipes clean through O_EXCL or is
	// refused outright — never followed.
	part := staging + ".part"
	f, feff, err := openStagingFile(part)
	if err != nil {
		return s.transferFail(err.Error())
	}
	// Clamp the resume base to what the client offered: a stale .part left
	// by an earlier, larger upload must be truncated down, never acked past
	// the offer — the client hard-fails an oversize ack and the .part would
	// never be hash-checked/discarded, bricking retries for this path.
	effective := min(feff, offer.Offset)
	if err := f.Truncate(effective); err != nil {
		_ = f.Close()
		return s.transferFail("cannot open staging file")
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return s.transferFail("cannot open staging file")
	}
	defer func() { _ = f.Close() }()

	if err := s.fw.json(protocol.TypeFileAck, protocol.FileAck{Offset: effective}); err != nil {
		return err
	}

	next := effective
	for {
		if err := s.ctx.Err(); err != nil {
			return err // .part survives — the next attempt resumes from it
		}
		s.boundRead(transferFrameTimeout)
		typ, payload, err := s.readFrame()
		if err != nil {
			return err
		}
		switch typ {
		case protocol.TypeFileChunk:
			off, data, derr := protocol.DecodeChunk(payload)
			if derr != nil || off != next || off+int64(len(data)) > offer.Size {
				return s.transferFail("invalid transfer request")
			}
			if _, err := f.WriteAt(data, off); err != nil {
				return s.transferFail("cannot write staging file")
			}
			next = off + int64(len(data))
		case protocol.TypeFileDone:
			var done protocol.FileDone
			dec := json.NewDecoder(bytes.NewReader(payload))
			dec.DisallowUnknownFields()
			if dec.Decode(&done) != nil {
				return s.transferFail("invalid transfer request")
			}
			if err := commitStaged(f, staging, done.SHA256); err != nil {
				return s.transferFail(err.Error())
			}
			if !h.Unzip {
				return writeExit(s.fw, s.entry, 0)
			}
			n, xerr := extractZip(s.ctx, staging, target, h.ZipMode, live.MaxTransferBytes)
			_ = os.Remove(staging)
			if xerr != nil {
				return s.transferFail(xerr.Error())
			}
			log.Printf("unzip ok: %s (%d entries)", target, n)
			return writeExit(s.fw, s.entry, 0)
		default:
			return s.transferFail("invalid transfer request")
		}
	}
}

// commitStaged fsyncs, re-reads the staged file for its whole-file SHA-256,
// and either renames over the target or discards the .part (spec §5.7: a
// corrupt prefix never poisons retries). The returned error text is already
// user-facing.
func commitStaged(f *os.File, target, claimed string) error {
	part := target + ".part"
	if err := f.Sync(); err != nil {
		return errors.New("cannot write staging file")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return errors.New("cannot write staging file")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return errors.New("cannot write staging file")
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), claimed) {
		_ = os.Remove(part)
		return errors.New("sha256 mismatch")
	}
	if err := f.Close(); err != nil {
		return errors.New("cannot write staging file")
	}
	if err := os.Rename(part, target); err != nil {
		return errors.New("cannot write file")
	}
	// Dir fsync (M-8): make the rename durable — this is the emergency path
	// used during disasters; "put ok" must survive a crash seconds later.
	// N10: surfacing a dir-sync failure here is INTENTIONALLY asymmetric
	// with atomicfile.Write, which treats SyncDir as best-effort: there the
	// rename has landed for config/vault saves and reporting an error
	// would falsely claim the write failed. Here no success has been sent
	// to the client yet, so failing surfaces the durability loss instead
	// of acking a put a crash could silently undo.
	if err := atomicfile.SyncDir(filepath.Dir(target)); err != nil {
		return errors.New("cannot write file")
	}
	return nil
}

// handleGet streams the source at h.Name (~ expanded): regular-file +
// size-cap guards, a FileOffer carrying the sanitized basename and size so
// the client can pick its destination and progress total, the client's
// FileAck resume offset, then chunks + a whole-file FileDone (spec §5.7).
func (c *Core) handleGet(cc connCtx) error {
	s := newSession(cc)
	h := s.h
	src := expandRemotePath(h.Name)
	fi, err := os.Stat(src)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return s.transferFail("file not found")
		}
		return s.transferFail("cannot read file")
	}
	if !fi.Mode().IsRegular() {
		return s.transferFail("not a regular file — refused")
	}
	live, err := config.Load(c.dataDir)
	if err != nil {
		return err
	}
	if fi.Size() > live.MaxTransferBytes {
		return s.transferFail("file too large")
	}
	s.fw.boundWrite(transferFrameTimeout)
	if err := s.fw.json(protocol.TypeFileOffer, protocol.Offer{
		Name: filepath.Base(src), Size: fi.Size(),
	}); err != nil {
		return err
	}
	var ack protocol.FileAck
	s.boundRead(transferFrameTimeout)
	if err := protocol.ReadJSON(s.rw, protocol.TypeFileAck, &ack); err != nil {
		return err
	}
	effective := min(max(ack.Offset, 0), fi.Size())

	r, err := os.Open(src)
	if err != nil {
		return s.transferFail("cannot read file")
	}
	defer func() { _ = r.Close() }()
	sha, err := streamFile(s.ctx, r, fi.Size(), effective, s.fw)
	if err != nil {
		return s.transferFail("cannot read file")
	}
	if err := s.fw.json(protocol.TypeFileDone, protocol.FileDone{SHA256: sha}); err != nil {
		return err
	}
	return writeExit(s.fw, s.entry, 0)
}

// streamFile writes the file's bytes [offset, size) as TypeFileChunk frames
// (the [0, offset) prefix is hashed but not sent) and returns the whole-file
// SHA-256 — one sequential pass, checked ctx between chunks.
func streamFile(ctx context.Context, r io.ReadSeeker, size, offset int64, fw *frameWriter) (string, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	hash := sha256.New()
	if offset > 0 {
		if _, err := io.CopyN(hash, r, offset); err != nil {
			return "", err
		}
	}
	buf := make([]byte, protocol.FileChunkSize)
	off := offset
	for off < size {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n := int64(len(buf))
		if remain := size - off; remain < n {
			n = remain
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return "", err
		}
		if _, err := hash.Write(buf[:n]); err != nil {
			return "", err
		}
		// Bound each chunk: a client that vanishes mid-download leaves this
		// Write parked in the kernel, holding the single session slot.
		fw.boundWrite(transferFrameTimeout)
		if err := fw.write(protocol.TypeFileChunk, protocol.EncodeChunk(off, buf[:n])); err != nil {
			return "", err
		}
		off += n
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
