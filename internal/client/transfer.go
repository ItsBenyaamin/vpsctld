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
	"time"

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

// A transfer that stops making progress must not block forever. Session.Clear
// removes the handshake deadline once the transfer is under way, and nothing
// re-arms one, so a path that silently stops delivering bytes (ISP filtering,
// a proxy that quit forwarding, a killed NAT entry) leaves the client parked in
// the kernel's Write until a human kills it — the reported "upload works only
// half way and hangs". TCP will not surface an error for that: it keeps
// retransmitting for ~15 minutes.
//
// transferStall bounds one chunk in either direction. On expiry the attempt is
// abandoned and putStream/Get re-dial through the normal failover walk; the
// server's .part offset makes the retry lossless, so the second attempt resumes
// where the first stopped instead of restarting the file.
// transferVerdict bounds the wait for the server's hash verdict, which is
// slower than a chunk (it fsyncs and re-reads the whole file) but still finite.
// Variables so tests can shrink them.
var (
	// A dead path parks this Write in the kernel forever; bounding it turns
	// the hang into a resume (see transferStall). Keep this above the
	// server's transferFrameTimeout (20s) so the server releases the single
	// session slot before the retry arrives.
	transferStall      = 30 * time.Second
	transferVerdict    = 2 * time.Minute
	transferAttempts   = 3
	transferRetryDelay = time.Second
)

// stall marks an attempt that died because the transport stopped moving bytes
// rather than because the server refused the request. Only a stall may be
// resumed: a refusal (busy, too large, bad target) would be refused again.
type stall struct{ err error }

func (s stall) Error() string { return s.err.Error() }

func (s stall) Unwrap() error { return s.err }

// stalled tags a transport-side failure as resumable.
func stalled(err error) error {
	if err == nil {
		return nil
	}
	return stall{err: err}
}

func isStall(err error) bool {
	var s stall
	return errors.As(err, &s)
}

// boundWrite arms a deadline for the next write on transports that expose one.
// A transport without deadlines keeps the previous blocking behavior.
func boundWrite(rw io.ReadWriteCloser, d time.Duration) {
	if c, ok := rw.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = c.SetWriteDeadline(time.Now().Add(d))
	}
}

// boundRead arms a deadline for the next read, same rules as boundWrite.
func boundRead(rw io.ReadWriteCloser, d time.Duration) {
	if c, ok := rw.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = c.SetReadDeadline(time.Now().Add(d))
	}
}

// transferIOErr classifies an I/O failure from a transfer read that carried a
// self-imposed deadline. The WebSocket carriage reports a fired deadline as
// context.Canceled, which is indistinguishable from a user interrupt once it
// reaches the CLI: ExitCode would answer 130 as if Ctrl-C had been pressed. When
// the caller's ctx is still live the cancel can only be our own deadline, so
// it reads as a plain timeout (exit 1) and stays resumable. A real caller
// cancellation is returned unwrapped so the retry loop stops and 130 is
// honest. Every other transport failure is a dead path: still resumable.
func transferIOErr(ctx context.Context, what string, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return stalled(fmt.Errorf("%s: timed out", what))
	}
	return stalled(fmt.Errorf("%s: %w", what, err))
}

// sanitizeDownloadName validates a server-supplied download filename before
// it is joined under download_dir: plain names only — no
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
// 0, done=true); Error → mapped wire error. Only the read itself is
// classified as a transport failure; a server verdict stays a verdict.
func awaitFileAck(ctx context.Context, r io.Reader) (off int64, done bool, err error) {
	typ, payload, err := protocol.ReadFrame(r)
	if err != nil {
		return 0, false, transferIOErr(ctx, "waiting for the server's resume ack", err)
	}
	switch typ {
	case protocol.TypeFileAck:
		var ack protocol.FileAck
		if e := json.Unmarshal(payload, &ack); e != nil {
			return 0, false, fmt.Errorf("bad file ack from server")
		}
		return ack.Offset, false, nil
	case protocol.TypeExit:
		// A replayed duplicate's verdict: only Exit{0} means the op
		// already completed successfully — a recorded failure
		// (Error+Exit{1}) must surface as a failure, not a false done.
		var e protocol.ExitMsg
		if err := json.Unmarshal(payload, &e); err != nil {
			return 0, false, fmt.Errorf("bad exit from server")
		}
		if e.Code != 0 {
			return 0, false, fmt.Errorf("transfer failed (exit %d)", e.Code)
		}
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
	_, err := withFailover(ctx, p, dialPairs(p, p.PinnedProto(), "", notHTTP), opts.Notice,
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
			hs, err := openSession(c, verifier, hello)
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

// Put streams localPath onto the remote path. Resume is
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
	// The one-shot bulk carriage: a pinned http (--protocol http, or an
	// enroll-mandated Protocol of http) opts the transfer into a single
	// sealed POST (httpbulk.go) — the escape for paths whose WebSocket
	// bulk is clamped by mid-flow inspection while plain HTTP bodies pass.
	if p.PinnedProto() == "http" {
		return putHTTP(ctx, p, verifier, src, fi.Size(), filepath.Base(localPath), remotePath,
			false, "", opts)
	}
	return putStream(ctx, p, verifier, src, fi.Size(), filepath.Base(localPath), remotePath,
		false, "", opts)
}

// putStream uploads with resume across stalled attempts: each attempt that
// dies on a dead transport is retried through the failover walk, and the
// server's acked .part offset means the retry only sends what is still
// missing. A refusal (busy, too large, bad target) stops at once.
func putStream(ctx context.Context, p vault.Profile, verifier []byte, src io.ReadSeeker,
	size int64, name, remotePath string, unzip bool, zipMode string,
	opts TransferOptions) error {
	// PutArchive inherits the bulk escape the same way Put opts in: one
	// sealed POST carries the whole archive (unzip/zipMode reach the server
	// through the Hello).
	if p.PinnedProto() == "http" {
		return putHTTP(ctx, p, verifier, src, size, name, remotePath, unzip, zipMode, opts)
	}
	for attempt := 1; ; attempt++ {
		err := putStreamOnce(ctx, p, verifier, src, size, name, remotePath, unzip, zipMode, opts)
		if err == nil {
			return nil
		}
		if !isStall(err) {
			return err
		}
		if attempt >= transferAttempts {
			return fmt.Errorf("upload stalled after %d attempts — the path stopped delivering data: %w", attempt, err)
		}
		if !sleepFn(ctx, transferRetryDelay) {
			return ctx.Err()
		}
	}
}

// putStreamOnce is one upload attempt. It hashes the source, dials (with
// failover), offers it, honors the server's resume offset, streams the
// missing bytes, then waits for the server's verdict. unzip/zipMode make the
// server treat the payload as a folder archive instead of a plain file.
func putStreamOnce(ctx context.Context, p vault.Profile, verifier []byte, src io.ReadSeeker,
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
	boundWrite(rw, transferStall)
	if err := s.WriteJSON(protocol.TypeFileOffer, protocol.Offer{
		Name: name, Size: size, SHA256: wantSHA, Offset: size,
	}); err != nil {
		return transferIOErr(ctx, "sending the file offer", err)
	}
	boundRead(rw, transferStall)
	effective, alreadyDone, err := awaitFileAck(ctx, rw)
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
		// A dead path parks this Write in the kernel forever; bounding it
		// turns the hang into a resume (see transferStall).
		boundWrite(rw, transferStall)
		if err := s.WriteFrame(protocol.TypeFileChunk, protocol.EncodeChunk(off, buf[:n])); err != nil {
			return fmt.Errorf("sending chunk at %d: %w", off, stalled(err))
		}
		off += n
		if opts.Progress != nil {
			opts.Progress(off, size)
		}
	}
	boundWrite(rw, transferVerdict)
	if err := s.WriteJSON(protocol.TypeFileDone, protocol.FileDone{SHA256: wantSHA}); err != nil {
		return stalled(err)
	}
	boundRead(rw, transferVerdict)
	typ, payload, err := protocol.ReadFrame(rw)
	if err != nil {
		return transferIOErr(ctx, "waiting for the server's verdict", err)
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

// Get downloads with resume across stalled attempts: the local partial file
// is the resume state, so a stalled read is retried instead of hanging.
func Get(ctx context.Context, p vault.Profile, verifier []byte, remotePath, localPath string, opts TransferOptions) error {
	// One-shot bulk download (httpbulk.go): a pinned http (CLI --protocol
	// or the enroll-mandated Protocol) rides the clear POST/reply pair
	// instead of the clamp-prone WebSocket bulk.
	if p.PinnedProto() == "http" {
		return getHTTP(ctx, p, verifier, remotePath, localPath, opts)
	}
	for attempt := 1; ; attempt++ {
		err := getOnce(ctx, p, verifier, remotePath, localPath, opts)
		if err == nil {
			return nil
		}
		if !isStall(err) {
			return err
		}
		if attempt >= transferAttempts {
			return fmt.Errorf("download stalled after %d attempts — the path stopped delivering data: %w", attempt, err)
		}
		if !sleepFn(ctx, transferRetryDelay) {
			return ctx.Err()
		}
	}
}

// getOnce is one download attempt: dial, offer metadata, honor the local
// partial size as the resume offset, then stream chunks to disk. When
// localPath is an existing directory the server-offered filename is sanitized
// and joined under it.
func getOnce(ctx context.Context, p vault.Profile, verifier []byte, remotePath, localPath string, opts TransferOptions) error {
	rw, s, stop, err := openTransferSession(ctx, p, verifier, protocol.Hello{
		Session: "get", Name: remotePath,
	}, opts)
	if err != nil {
		return err
	}
	defer rw.Close()
	defer stop()
	// The server offers metadata first: sanitized basename + size.
	boundRead(rw, transferStall)
	typ, payload, err := protocol.ReadFrame(rw)
	if err != nil {
		return transferIOErr(ctx, "waiting for the server's file offer", err)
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
	boundWrite(rw, transferStall)
	if err := s.WriteJSON(protocol.TypeFileAck, protocol.FileAck{Offset: partial}); err != nil {
		return stalled(err)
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
		boundRead(rw, transferStall)
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			return transferIOErr(ctx, "connection lost during transfer", err)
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
				// The acked prefix does not match the server's file — either the
				// remote changed since an earlier attempt or the local copy is
				// damaged. Every later resume re-hashes this same prefix and
				// fails forever, so the only recoverable outcome is to discard it
				// now and let the next attempt start from zero (the server's put
				// path already drops its .part file for the same reason).
				_ = f.Close()
				if rerr := os.Remove(dest); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					return fmt.Errorf("sha256 mismatch — could not discard %s: %w", dest, rerr)
				}
				return fmt.Errorf("sha256 mismatch — discarded the partial file %s, run the transfer again to restart", dest)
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
