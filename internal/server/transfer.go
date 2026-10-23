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
	"os"
	"path/filepath"
	"strings"

	"vpscontroller/internal/config"
	"vpscontroller/internal/protocol"
)

// transferChunk is the FileChunk data payload the server streams (spec §5.6:
// ≤64 KiB data + 8 B offset prefix stays inside the per-type cap).
const transferChunk = 64 << 10

// transferFail is the transfer refusal exit: the session's single Error
// frame plus TypeExit(1) — a completed op (spec §5.7).
func (s session) transferFail(msg string) error {
	return s.fail(msg, 1)
}

// handlePut receives the local file onto h.Name with stateless resume
// (spec §5.7, H6/M7): size cap + regular-file target guards, staging at
// `<target>.part` (O_EXCL fresh / verified resume, 0600, never through a
// symlink), whole-file SHA-256 checked against FileDone, atomic rename.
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
	// Target guard: an existing target must be a regular file — never a
	// symlink, device, or FIFO; a missing target is a new path (spec §5.7).
	if fi, err := os.Lstat(h.Name); err == nil {
		if !fi.Mode().IsRegular() {
			return s.transferFail("not a regular file — refused")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return s.transferFail("not a regular file — refused")
	}

	// Staging: open FIRST, then fstat the resulting fd (M-8: the previous
	// Lstat→OpenFile pair was a TOCTOU window — the fd check is the only
	// authoritative one). A good existing .part (regular file we own) is the
	// resume base; anything else (symlink — O_NOFOLLOW makes the open fail
	// with ELOOP, foreign owner, missing) wipes clean through O_EXCL or is
	// refused outright — never followed.
	part := h.Name + ".part"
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
			return c.finishPut(s, f, h.Name, done.SHA256)
		default:
			return s.transferFail("invalid transfer request")
		}
	}
}

// finishPut fsyncs, re-reads the staged file for its whole-file SHA-256,
// and either renames over the target or discards the .part (spec §5.7:
// a corrupt prefix never poisons retries).
func (c *Core) finishPut(s session, f *os.File, target, claimed string) error {
	part := target + ".part"
	if err := f.Sync(); err != nil {
		return s.transferFail("cannot write staging file")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return s.transferFail("cannot write staging file")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return s.transferFail("cannot write staging file")
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), claimed) {
		_ = os.Remove(part)
		return s.transferFail("sha256 mismatch")
	}
	if err := f.Close(); err != nil {
		return s.transferFail("cannot write staging file")
	}
	if err := os.Rename(part, target); err != nil {
		return s.transferFail("cannot write file")
	}
	// Dir fsync (M-8): make the rename durable — this is the emergency path
	// used during disasters; "put ok" must survive a crash seconds later.
	if err := syncRenameDir(filepath.Dir(target)); err != nil {
		return s.transferFail("cannot write file")
	}
	return writeExit(s.fw, s.entry, 0)
}

// handleGet streams the source at h.Name: regular-file + size-cap guards,
// a FileOffer carrying the sanitized basename and size so the client can
// pick its destination and progress total, the client's FileAck resume
// offset, then chunks + a whole-file FileDone (spec §5.7).
func (c *Core) handleGet(cc connCtx) error {
	s := newSession(cc)
	h := s.h
	fi, err := os.Stat(h.Name)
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
	if err := s.fw.json(protocol.TypeFileOffer, protocol.Offer{
		Name: filepath.Base(h.Name), Size: fi.Size(),
	}); err != nil {
		return err
	}
	var ack protocol.FileAck
	if err := protocol.ReadJSON(s.rw, protocol.TypeFileAck, &ack); err != nil {
		return err
	}
	effective := min(max(ack.Offset, 0), fi.Size())

	r, err := os.Open(h.Name)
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
		if err := fw.write(protocol.TypeFileChunk, protocol.EncodeChunk(off, buf[:n])); err != nil {
			return "", err
		}
		off += n
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
