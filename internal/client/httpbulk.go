package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// One-shot bulk put/get (the WS-bulk throttle escape): a WebSocket carriage
// carrying bulk frames is clamped by the path's mid-flow inspection at
// roughly 16–32 KiB in BOTH directions (raw TCP and every front agree), while
// the same path's plain HTTP request bodies pass at full length. So bulk
// travels as ONE POST: the sealed body carries Response ‖ Hello ‖
// FileOffer ‖ FileChunk* ‖ FileDone, and the sealed response carries
// Ack/FileAck or FileOffer/Chunk*/FileDone frames. Identity stays Noise IK —
// TLS only wraps whatever the front chooses to run.
//
// The server mirrors this on the http one-shot branch: parseHTTPPayload
// returns the frames after the Hello, handlePut consumes them from memory,
// and handleGet's resume ack is synthesized from the request Hello's offset.

// maxBulkReply bounds one one-shot bulk reply in memory (the server's
// maxHTTPResponse matches).
const maxBulkReply = 64 << 20

// putHTTP opts the put path (and the archive put built on it) into the
// one-shot bulk carriage when the profile pins --protocol http.
func putHTTP(ctx context.Context, p vault.Profile, verifier []byte, src io.ReadSeeker,
	size int64, name, remotePath string, unzip bool, zipMode string,
	opts TransferOptions) error {
	wantSHA, err := fileSHA256(src)
	if err != nil {
		return err
	}

	h := protocol.Hello{
		Session: "put", OpID: "", Ts: time.Now().Unix(), Cmd: "",
		Name: remotePath, Size: size, SHA256: wantSHA,
		Unzip: unzip, ZipMode: zipMode,
	}
	h.OpID, err = freshOpID()
	if err != nil {
		return err
	}
	h.Ts = time.Now().Unix()
	// The frames after Response (Hello ‖ Offer ‖ Chunk* ‖ Done) are
	// plaintext and identical for every dial address; only the Response
	// frame (keyed to the handshake transcript) and the sealing differ
	// per attempt. Build the suffix once and let the per-address builder
	// re-seal it under a fresh ephemeral (M1) instead of replaying the
	// first attempt's sealed body — a replay would hit the server's
	// seen-cache as a 409 auth failure on the failover leg.
	var suffix bytes.Buffer
	fw := protocol.NewFrameWriter(&suffix)
	if err := fw.JSON(protocol.TypeHello, h); err != nil {
		return err
	}
	// Offer.Offset pins the transfer at zero: a stale .part from a session
	// upload would otherwise clamp the start above the bulk frames (which
	// always stream the whole file).
	if err := fw.JSON(protocol.TypeFileOffer, protocol.Offer{
		Name: name, Size: size, SHA256: wantSHA, Offset: 0,
	}); err != nil {
		return err
	}
	buf := make([]byte, protocol.FileChunkSize)
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}
	off := int64(0)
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
		if opts.Progress != nil {
			opts.Progress(off, size)
		}
	}
	if err := fw.JSON(protocol.TypeFileDone, protocol.FileDone{SHA256: wantSHA}); err != nil {
		return err
	}
	suffixBytes := suffix.Bytes()
	build := func() ([]byte, func([]byte) ([]byte, error), error) {
		co, err := newClientOneShot(p, verifier)
		if err != nil {
			return nil, nil, err
		}
		var pay bytes.Buffer
		pfw := protocol.NewFrameWriter(&pay)
		if err := pfw.Write(protocol.TypeResponse, auth.Response(verifier, co.Transcript())); err != nil {
			return nil, nil, err
		}
		pay.Write(suffixBytes)
		body, err := co.Body(pay.Bytes())
		if err != nil {
			return nil, nil, err
		}
		return body, co.Finish, nil
	}
	respBody, finish, err := postOneShotBuild(ctx, p, build)
	if err != nil {
		return err
	}
	frames, err := finish(respBody)
	if err != nil {
		return err
	}
	return consumeOneShotPut(frames, opts, size)
}

// newClientOneShot starts a fresh IK one-shot handshake (fresh ephemeral
// per call) for one dial address.
func newClientOneShot(p vault.Profile, verifier []byte) (*noiseconn.ClientOneShot, error) {
	static, err := clientNoiseStatic(p.NoiseClientPriv)
	if err != nil {
		return nil, err
	}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)
	return noiseconn.NewClientOneShot(static, serverPub, verifier)
}

// postOneShot submits one sealed one-shot body to every dial target. The
// Host header stays the dialed name (a front routes by it, and the pinned
// name is exactly what escapes the path's name-based throttle); the dial
// itself resolves to v4 first so a broken v6 route cannot blackhole it.
//
// Kept for callers/tests that already hold a sealed body; the bulk put/get
// paths use postOneShotBuild so each address gets a freshly sealed body.
func postOneShot(ctx context.Context, p vault.Profile, body []byte) ([]byte, error) {
	respBody, _, err := postOneShotBuild(ctx, p, func() ([]byte, func([]byte) ([]byte, error), error) {
		return body, nil, nil
	})
	return respBody, err
}

// postOneShotBuild is postOneShot with a per-address body builder: build is
// invoked once per dial target so every attempt carries a fresh Noise
// ephemeral (M1) instead of replaying byte-identical msg1 bytes — a replay
// would be answered by the server's seen-cache (409) even when the first
// address never reached it. build also returns the attempt's Finish, bound
// to that attempt's handshake; the returned finish belongs to the attempt
// that succeeded. A non-200 (a proxy's 502 above all) or a truncated reply
// moves on to the next address; the last error is returned after the walk.
func postOneShotBuild(ctx context.Context, p vault.Profile, build func() ([]byte, func([]byte) ([]byte, error), error)) ([]byte, func([]byte) ([]byte, error), error) {
	if err := ValidateProfileDial(p); err != nil {
		return nil, nil, err
	}
	var last error
	for _, addr := range dialTargets(p, "") {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		body, finish, berr := build()
		if berr != nil {
			return nil, nil, berr
		}
		lg := legFor(p, addr)
		target := net.JoinHostPort(v4Addr(lg.Addr), strconv.Itoa(lg.Port))
		u := url.URL{Scheme: "http", Host: target, Path: "/"}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		if net.ParseIP(lg.Addr) == nil {
			req.Host = lg.Addr
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := httpClient.Do(req)
		if err != nil {
			last = err
			continue
		}
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBulkReply+1))
		resp.Body.Close()
		if err != nil {
			last = err
			continue
		}
		if len(respBody) > maxBulkReply {
			last = fmt.Errorf("http response exceeds %d bytes", maxBulkReply)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			last = httpWireError(resp.StatusCode, respBody)
			continue
		}
		return respBody, finish, nil
	}
	if last == nil {
		last = errors.New("profile has no dial address")
	}
	return nil, nil, last
}

// consumeOneShotPut walks the sealed put reply: Ack, FileAck(start 0), Exit.
func consumeOneShotPut(frames []byte, opts TransferOptions, size int64) error {
	r := bytes.NewReader(frames)
	if err := awaitAck(r); err != nil {
		return err
	}
	for {
		typ, payload, err := protocol.ReadFrame(r)
		if err != nil {
			return fmt.Errorf("waiting for server: %w", err)
		}
		switch typ {
		case protocol.TypeFileAck:
			var ack protocol.FileAck
			if e := json.Unmarshal(payload, &ack); e != nil {
				return fmt.Errorf("bad file ack from server")
			}
			if ack.Offset != 0 {
				return fmt.Errorf("invalid resume offset from server — a stale .part is pinning this target; remove it or use a session protocol")
			}
			if opts.Progress != nil {
				opts.Progress(size, size)
			}
		case protocol.TypeExit:
			var e protocol.ExitMsg
			if err := json.Unmarshal(payload, &e); err != nil {
				return fmt.Errorf("bad exit from server")
			}
			if e.Code != 0 {
				return fmt.Errorf("transfer failed (exit %d)", e.Code)
			}
			return nil
		case protocol.TypeError:
			return mapWireError(payload)
		default:
			return fmt.Errorf("expected file ack from server, got frame type 0x%02x", typ)
		}
	}
}

// getHTTP downloads over the one-shot bulk carriage: Hello(get), and the
// sealed reply streams the whole file. Local partials resume through the
// Hello's offset.
func getHTTP(ctx context.Context, p vault.Profile, verifier []byte, remotePath, localPath string,
	opts TransferOptions) error {
	// One-shot get resume rides the Hello's offset: the server hashes the
	// [0, offset) prefix server-side and streams only the missing tail.
	// A directory destination (M2, session-get parity) has no partial of
	// its own yet: the offered basename is only known after the reply, so
	// the resume offset inside consumeOneShotGet is resolved from the
	// joined destination file instead.
	partial := int64(0)
	if fi, serr := os.Stat(localPath); serr == nil && !fi.IsDir() {
		if !fi.Mode().IsRegular() {
			return errors.New("not a regular file — refused")
		}
		partial = max(fi.Size(), 0)
	}
	opID, err := freshOpID()
	if err != nil {
		return err
	}
	// M1: a fresh handshake (and Response over its transcript) per dial
	// address; postOneShotBuild invokes build once per target.
	build := func() ([]byte, func([]byte) ([]byte, error), error) {
		co, err := newClientOneShot(p, verifier)
		if err != nil {
			return nil, nil, err
		}
		h := protocol.Hello{Session: "get", Name: remotePath, Offset: partial, OpID: opID, Ts: time.Now().Unix()}
		var pay bytes.Buffer
		fw := protocol.NewFrameWriter(&pay)
		if err := fw.Write(protocol.TypeResponse, auth.Response(verifier, co.Transcript())); err != nil {
			return nil, nil, err
		}
		if err := fw.JSON(protocol.TypeHello, h); err != nil {
			return nil, nil, err
		}
		body, err := co.Body(pay.Bytes())
		if err != nil {
			return nil, nil, err
		}
		return body, co.Finish, nil
	}
	respBody, finish, err := postOneShotBuild(ctx, p, build)
	if err != nil {
		return err
	}
	frames, err := finish(respBody)
	if err != nil {
		return err
	}
	return consumeOneShotGet(ctx, frames, localPath, partial, opts)
}

// consumeOneShotGet walks the sealed get reply into the local destination.
// partial is the local file's size before this download; the server streamed
// from min(partial, advertised size) — the same clamp both sides compute —
// so chunk offsets start there.
func consumeOneShotGet(ctx context.Context, frames []byte, localPath string,
	partial int64, opts TransferOptions) error {
	r := bytes.NewReader(frames)
	var offer protocol.Offer
	var haveOffer bool
	var haveDone bool // a hash-verified FileDone arrived (see TypeFileDone)
	hash := sha256.New()
	var f *os.File
	destPath := localPath // resolved at the offer (directory destinations)
	off := partial
	closeFile := func() {
		if f != nil {
			_ = f.Close()
			f = nil
		}
	}
	defer closeFile()
	// The destination opens lazily at the offer: the offered name is joined
	// under a directory destination like the session download, and the local
	// partial is hashed but not re-received (session download parity). The
	// resume offset (partial) was pinned in the Hello before the offer was
	// known, so a directory destination restarts at zero — getHTTP passes
	// partial=0 there — rather than resuming a file whose name was not yet
	// known when the Hello was sealed.
	once := func() error {
		dest := localPath
		if fi, serr := os.Stat(localPath); serr == nil && fi.IsDir() {
			name, nerr := sanitizeDownloadName(offer.Name)
			if nerr != nil {
				return nerr
			}
			dest = filepath.Join(localPath, name)
		}
		destPath = dest
		var err error
		f, err = OpenPrivateFile(dest, os.O_RDWR|os.O_CREATE)
		if err != nil {
			return err
		}
		n := min(partial, offer.Size)
		if n < 0 {
			n = 0
		}
		off = n
		if err := f.Truncate(n); err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.CopyN(hash, f, n); err != nil {
			return err
		}
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		typ, payload, err := protocol.ReadFrame(r)
		if err != nil {
			return fmt.Errorf("waiting for server: %w", err)
		}
		switch typ {
		case protocol.TypeAck:
			// op dedup ack — nothing to carry
		case protocol.TypeFileOffer:
			if haveOffer {
				return errors.New("duplicate file offer from server")
			}
			if e := json.Unmarshal(payload, &offer); e != nil {
				return fmt.Errorf("bad file offer from server")
			}
			haveOffer = true
			if err := once(); err != nil {
				return err
			}
		case protocol.TypeFileChunk:
			cOff, data, derr := protocol.DecodeChunk(payload)
			if derr != nil {
				return fmt.Errorf("bad chunk from server")
			}
			if cOff != off {
				return fmt.Errorf("invalid chunk offset from server")
			}
			if f == nil {
				return errors.New("chunk before file offer")
			}
			if off+int64(len(data)) > offer.Size {
				// Cap the receive at the advertised size (session-get
				// parity, transfer.go): a broken/hostile server streaming
				// past its own Offer must not grow the file unbounded.
				return fmt.Errorf("server streamed %d bytes past the advertised size", off+int64(len(data))-offer.Size)
			}
			if _, err := hash.Write(data); err != nil {
				return err
			}
			if _, err := f.WriteAt(data, off); err != nil {
				return err
			}
			off += int64(len(data))
			if opts.Progress != nil {
				opts.Progress(off, offer.Size)
			}
		case protocol.TypeFileDone:
			var done protocol.FileDone
			if e := json.Unmarshal(payload, &done); e != nil {
				return fmt.Errorf("bad file done from server")
			}
			if f != nil {
				if err := f.Sync(); err != nil {
					closeFile()
					return err
				}
				closeFile()
			}
			if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), done.SHA256) {
				// Mirror the session download (transfer.go): every later
				// resume re-hashes this same prefix and fails forever, so
				// discard the destination now and let the next attempt
				// start from zero.
				if rerr := os.Remove(destPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					return fmt.Errorf("sha256 mismatch — could not discard %s: %w", destPath, rerr)
				}
				return fmt.Errorf("sha256 mismatch — discarded the partial file %s, run the transfer again to restart", destPath)
			}
			if haveOffer && off != offer.Size {
				return fmt.Errorf("server streamed %d of %d bytes", off, offer.Size)
			}
			haveDone = true
		case protocol.TypeExit:
			closeFile()
			var e protocol.ExitMsg
			if err := json.Unmarshal(payload, &e); err != nil {
				return fmt.Errorf("bad exit from server")
			}
			if e.Code != 0 {
				return fmt.Errorf("transfer failed (exit %d)", e.Code)
			}
			// Exit alone is not success: a duplicate replay must still
			// deliver the offer, the chunks and a hash-verified
			// FileDone before completion is accepted.
			if !haveOffer || !haveDone {
				return errors.New("server exit before transfer completed")
			}
			return nil
		case protocol.TypeError:
			closeFile()
			return mapWireError(payload)
		default:
			return fmt.Errorf("expected file frames from server, got frame type 0x%02x", typ)
		}
	}
}
