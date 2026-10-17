package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// Progress reports transfer position: done of total bytes. total is 0 only
// when the remote size is unknown.
type Progress func(done, total int64)

// transferChunk is the FileChunk data payload (spec §5.6: ≤64 KiB data +
// 8 B offset prefix inside the per-type cap).
const transferChunk = 64 << 10

// sanitizeDownloadName validates a server-supplied download filename before
// it is joined under download_dir (spec §4.14/M6): plain names only — no
// separators, no absolute paths, no dot-dot traversal.
func sanitizeDownloadName(name string) (string, error) {
	if name == "" || name == "." || name == ".." ||
		filepath.IsAbs(name) || strings.ContainsAny(name, `/\`) {
		return "", errors.New("unsafe filename from server")
	}
	return name, nil
}

// connCloser closes rw when ctx is done so a blocked read unblocks; the
// returned stop function releases the watcher on normal completion.
func connCloser(ctx context.Context, rw io.Closer) (stop func()) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rw.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

// fileSHA256 seeks r to the start and returns the lowercase hex SHA-256 of
// its whole content.
func fileSHA256(f *os.File) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// awaitFileAck reads the frame after the transfer handshake: FileAck →
// resume offset; Exit → the op already completed (duplicate replay, offset
// 0, done=true); Error → mapped wire error.
func awaitFileAck(r io.Reader) (off int64, done bool, err error) {
	typ, payload, err := protocol.ReadFrame(r)
	if err != nil {
		return 0, false, fmt.Errorf("waiting for server: %w", err)
	}
	switch typ {
	case protocol.TypeFileAck:
		var ack protocol.FileAck
		if e := json.Unmarshal(payload, &ack); e != nil {
			return 0, false, fmt.Errorf("bad file ack from server")
		}
		return ack.Offset, false, nil
	case protocol.TypeExit:
		return 0, true, nil
	case protocol.TypeError:
		return 0, false, mapWireError(payload)
	default:
		return 0, false, fmt.Errorf("expected file ack from server, got frame type 0x%02x", typ)
	}
}

// Put streams localPath onto the remote path (spec §5.7). Resume is
// stateless: the full local size is offered, the server acks how much of it
// already exists in its staging file, and streaming starts there. The
// whole-file SHA-256 is verified server-side before the target is replaced.
func Put(ctx context.Context, p vault.Profile, verifier []byte, localPath, remotePath string, progress Progress) error {
	src, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	fi, err := src.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file — refused")
	}
	size := fi.Size()
	wantSHA, err := fileSHA256(src)
	if err != nil {
		return err
	}

	rw, err := dialFor(ctx, p)
	if err != nil {
		return err
	}
	defer rw.Close()
	stop := connCloser(ctx, rw)
	defer stop()
	// Bound the challenge too — a silent server must fail, not hang.
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	fw := protocol.NewFrameWriter(rw)
	if err := doChallenge(rw, fw, verifier); err != nil {
		return err
	}
	op, err := freshOpID()
	if err != nil {
		return err
	}
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if err := fw.JSON(protocol.TypeHello, protocol.Hello{
		Session: "put", OpID: op, Ts: time.Now().Unix(),
		Name: remotePath, Size: size, SHA256: wantSHA,
	}); err != nil {
		return err
	}
	if err := awaitAck(rw); err != nil {
		return err
	}
	if err := fw.JSON(protocol.TypeFileOffer, protocol.Offer{
		Name: remotePath, Size: size, SHA256: wantSHA, Offset: size,
	}); err != nil {
		return err
	}
	effective, alreadyDone, err := awaitFileAck(rw)
	if err != nil {
		return err
	}
	if alreadyDone {
		return nil // duplicate replay: the transfer already completed
	}
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Time{})
	}
	if effective < 0 || effective > size {
		return fmt.Errorf("invalid resume offset from server")
	}
	if effective > 0 && progress != nil {
		progress(effective, size)
	}
	if _, err := src.Seek(effective, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, transferChunk)
	off := effective
	for off < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := int64(len(buf))
		if remain := size - off; remain < n {
			n = remain
		}
		if _, err := io.ReadFull(src, buf[:n]); err != nil {
			return err
		}
		if err := fw.Write(protocol.TypeFileChunk, protocol.EncodeChunk(off, buf[:n])); err != nil {
			return err
		}
		off += n
		if progress != nil {
			progress(off, size)
		}
	}
	if err := fw.JSON(protocol.TypeFileDone, protocol.FileDone{SHA256: wantSHA}); err != nil {
		return err
	}
	typ, payload, err := protocol.ReadFrame(rw)
	if err != nil {
		return fmt.Errorf("waiting for server: %w", err)
	}
	switch typ {
	case protocol.TypeExit:
		var e protocol.ExitMsg
		if json.Unmarshal(payload, &e) != nil {
			return fmt.Errorf("bad exit from server")
		}
		if e.Code != 0 {
			return fmt.Errorf("transfer failed (exit %d)", e.Code)
		}
		return nil
	case protocol.TypeError:
		return mapWireError(payload)
	default:
		return fmt.Errorf("expected completion from server, got frame type 0x%02x", typ)
	}
}

// Get streams the remote path into localPath (spec §5.7). When localPath is
// an existing directory the server-offered filename is sanitized and joined
// under it; a partial local file resumes the transfer from its size.
func Get(ctx context.Context, p vault.Profile, verifier []byte, remotePath, localPath string, progress Progress) error {
	rw, err := dialFor(ctx, p)
	if err != nil {
		return err
	}
	defer rw.Close()
	stop := connCloser(ctx, rw)
	defer stop()
	// Bound the challenge too — a silent server must fail, not hang.
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	fw := protocol.NewFrameWriter(rw)
	if err := doChallenge(rw, fw, verifier); err != nil {
		return err
	}
	op, err := freshOpID()
	if err != nil {
		return err
	}
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if err := fw.JSON(protocol.TypeHello, protocol.Hello{
		Session: "get", OpID: op, Ts: time.Now().Unix(), Name: remotePath,
	}); err != nil {
		return err
	}
	if err := awaitAck(rw); err != nil {
		return err
	}
	// The server offers metadata first: sanitized basename + size.
	typ, payload, err := protocol.ReadFrame(rw)
	if err != nil {
		return fmt.Errorf("waiting for server: %w", err)
	}
	if typ == protocol.TypeError {
		return mapWireError(payload)
	}
	if typ != protocol.TypeFileOffer {
		return fmt.Errorf("expected file offer from server, got frame type 0x%02x", typ)
	}
	var offer protocol.Offer
	if err := json.Unmarshal(payload, &offer); err != nil {
		return fmt.Errorf("bad file offer from server")
	}
	dest := localPath
	if fi, serr := os.Stat(localPath); serr == nil && fi.IsDir() {
		name, nerr := sanitizeDownloadName(offer.Name)
		if nerr != nil {
			return nerr
		}
		dest = filepath.Join(localPath, name)
	}
	var partial int64
	if fi, serr := os.Stat(dest); serr == nil {
		if !fi.Mode().IsRegular() {
			return errors.New("not a regular file — refused")
		}
		partial = min(fi.Size(), offer.Size)
	}
	if err := fw.JSON(protocol.TypeFileAck, protocol.FileAck{Offset: partial}); err != nil {
		return err
	}
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Time{})
	}

	f, err := os.OpenFile(dest, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	hash := sha256.New()
	if partial > 0 {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.CopyN(hash, f, partial); err != nil {
			return err
		}
	}
	// discard any tail beyond the acked resume point
	if err := f.Truncate(partial); err != nil {
		return err
	}
	want := partial
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			return fmt.Errorf("connection lost during transfer: %w", err)
		}
		switch typ {
		case protocol.TypeFileChunk:
			off, data, derr := protocol.DecodeChunk(payload)
			if derr != nil || off != want {
				return fmt.Errorf("invalid chunk offset from server")
			}
			if want+int64(len(data)) > offer.Size {
				// M-1: cap the receive at the server-advertised size — a hostile
				// or broken server streaming past its own Offer must never grow
				// the local file unbounded (disk-fill from the receive side).
				return fmt.Errorf("server streamed %d bytes past the advertised size", want+int64(len(data))-offer.Size)
			}
			if _, err := hash.Write(data); err != nil {
				return err
			}
			if _, err := f.WriteAt(data, off); err != nil {
				return err
			}
			want += int64(len(data))
			if progress != nil {
				progress(want, offer.Size)
			}
		case protocol.TypeFileDone:
			var done protocol.FileDone
			if err := json.Unmarshal(payload, &done); err != nil {
				return fmt.Errorf("bad file done from server")
			}
			if want != offer.Size {
				return fmt.Errorf("incomplete transfer: got %d of %d bytes", want, offer.Size)
			}
			if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), done.SHA256) {
				return errors.New("sha256 mismatch")
			}
			return f.Sync()
		case protocol.TypeError:
			return mapWireError(payload)
		case protocol.TypeExit:
			return errors.New("server exit before transfer completed")
		default:
			return fmt.Errorf("unexpected frame type 0x%02x during transfer", typ)
		}
	}
}
