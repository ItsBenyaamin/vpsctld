package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// Progress reports transfer position: done of total bytes. total is 0 only
// when the remote size is unknown.
type Progress func(done, total int64)

// TransferOptions tunes one Put/Get: Progress reports bytes as they move;
// Notice receives the failover walk's per-transport messages (the same ones
// client.Run emits) so callers can show the connection flow instead of
// staring at a silent dial.
type TransferOptions struct {
	Progress Progress
	Notice   func(proto string, cause error, next string)
}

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
func fileSHA256(f io.ReadSeeker) (string, error) {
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

// openTransferSession dials with the failover walk and keeps the session
// INSIDE it: authentication and the server ack run per attempt, so a
// transport that opens but is then refused — most importantly a gRPC stream
// that Cloudflare's edge answers with a 403 HTML page, which DialGRPC only
// sees on the first read — moves on to the next protocol (wsn on a proxied
// domain, then the other address) instead of surfacing the edge error.
// Definitive verdicts (auth rejected, busy, file too large) stop the walk.
// The returned stop releases the ctx-close watcher; the caller closes rw.
func openTransferSession(ctx context.Context, p vault.Profile, verifier []byte,
	hello protocol.Hello, opts TransferOptions) (io.ReadWriteCloser, *Session, func(), error) {
	var (
		rw   io.ReadWriteCloser
		s    *Session
		stop func()
	)
	_, err := withFailover(ctx, p, dialPairs(p, p.DialProto, "", notHTTP), opts.Notice,
		func(ctx context.Context, p2 vault.Profile, proto string) error {
			dial, ok := protoDials[proto]
			if !ok {
				return errUnsupported(proto)
			}
			c, err := dial(ctx, p2)
			if err != nil {
				return err
			}
			st := connCloser(ctx, c)
			hs, err := Open(c, verifier, hello)
			if err == nil {
				err = awaitAck(c)
			}
			if err != nil {
				st()
				_ = c.Close()
				return err
			}
			rw, s, stop = c, hs, st
			return nil
		})
	if err != nil {
		return nil, nil, nil, err
	}
	return rw, s, stop, nil
}

// Put streams localPath onto the remote path (spec §5.7). Resume is
// stateless: the full local size is offered, the server acks how much of it
// already exists in its staging file, and streaming starts there. The
// whole-file SHA-256 is verified server-side before the target is replaced.
func Put(ctx context.Context, p vault.Profile, verifier []byte, localPath, remotePath string, opts TransferOptions) error {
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
	return putStream(ctx, p, verifier, src, fi.Size(), filepath.Base(localPath), remotePath,
		false, "", opts)
}

// putStream is the shared upload path: hash the source, dial (with
// failover), offer it, honor the server's resume offset, stream the missing
// bytes, then wait for the server's verdict. unzip/zipMode make the server
// treat the payload as a folder archive instead of a plain file.
func putStream(ctx context.Context, p vault.Profile, verifier []byte, src io.ReadSeeker,
	size int64, name, remotePath string, unzip bool, zipMode string,
	opts TransferOptions) error {
	wantSHA, err := fileSHA256(src)
	if err != nil {
		return err
	}

	rw, s, stop, err := openTransferSession(ctx, p, verifier, protocol.Hello{
		Session: "put", Name: remotePath, Size: size, SHA256: wantSHA,
		Unzip: unzip, ZipMode: zipMode,
	}, opts)
	if err != nil {
		return err
	}
	defer rw.Close()
	defer stop()
	// Offer.Name carries the file name the upload should take, not the
	// destination path (Hello.Name already has that): the server appends it
	// when the destination names an existing directory, cp-style. For a
	// folder archive it is the folder's own name.
	if err := s.WriteJSON(protocol.TypeFileOffer, protocol.Offer{
		Name: name, Size: size, SHA256: wantSHA, Offset: size,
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
	s.Clear()
	if effective < 0 || effective > size {
		return fmt.Errorf("invalid resume offset from server")
	}
	if effective > 0 && opts.Progress != nil {
		opts.Progress(effective, size)
	}
	if _, err := src.Seek(effective, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, protocol.FileChunkSize)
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
		if err := s.WriteFrame(protocol.TypeFileChunk, protocol.EncodeChunk(off, buf[:n])); err != nil {
			return err
		}
		off += n
		if opts.Progress != nil {
			opts.Progress(off, size)
		}
	}
	if err := s.WriteJSON(protocol.TypeFileDone, protocol.FileDone{SHA256: wantSHA}); err != nil {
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
func Get(ctx context.Context, p vault.Profile, verifier []byte, remotePath, localPath string, opts TransferOptions) error {
	rw, s, stop, err := openTransferSession(ctx, p, verifier, protocol.Hello{
		Session: "get", Name: remotePath,
	}, opts)
	if err != nil {
		return err
	}
	defer rw.Close()
	defer stop()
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
	if err := s.WriteJSON(protocol.TypeFileAck, protocol.FileAck{Offset: partial}); err != nil {
		return err
	}
	s.Clear()

	f, err := OpenPrivateFile(dest, os.O_RDWR|os.O_CREATE)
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
			if opts.Progress != nil {
				opts.Progress(want, offer.Size)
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
