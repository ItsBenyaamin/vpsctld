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

	static, err := clientNoiseStatic(p.NoiseClientPriv)
	if err != nil {
		return err
	}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)
	co, err := noiseconn.NewClientOneShot(static, serverPub, verifier)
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
	var pay bytes.Buffer
	fw := protocol.NewFrameWriter(&pay)
	if err := fw.Write(protocol.TypeResponse, auth.Response(verifier, co.Transcript())); err != nil {
		return err
	}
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
	src.Seek(0, io.SeekStart)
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
	body, err := co.Body(pay.Bytes())
	if err != nil {
		return err
	}
	respBody, err := postOneShot(ctx, p, body)
	if err != nil {
		return err
	}
	frames, err := co.Finish(respBody)
	if err != nil {
		return err
	}
	return consumeOneShotPut(frames, opts, size)
}

// postOneShot submits one sealed one-shot body to every dial target. The
// Host header stays the dialed name (a front routes by it, and the pinned
// name is exactly what escapes the path's name-based throttle); the dial
// itself resolves to v4 first so a broken v6 route cannot blackhole it.
func postOneShot(ctx context.Context, p vault.Profile, body []byte) ([]byte, error) {
	if err := ValidateProfileDial(p); err != nil {
		return nil, err
	}
	var last error
	for _, addr := range dialTargets(p, "") {
		lg := legFor(p, addr)
		target := net.JoinHostPort(v4Addr(lg.Addr), strconv.Itoa(lg.Port))
		u := url.URL{Scheme: "http", Host: target, Path: "/"}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
		if err != nil {
			return nil, err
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
			return nil, err
		}
		if len(respBody) > maxBulkReply {
			return nil, fmt.Errorf("http response exceeds %d bytes", maxBulkReply)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, httpWireError(resp.StatusCode, respBody)
		}
		return respBody, nil
	}
	if last == nil {
		last = errors.New("profile has no dial address")
	}
	return nil, last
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
	static, err := clientNoiseStatic(p.NoiseClientPriv)
	if err != nil {
		return err
	}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)
	co, err := noiseconn.NewClientOneShot(static, serverPub, verifier)
	if err != nil {
		return err
	}
	// One-shot get resume rides the Hello's offset: the server hashes the
	// [0, offset) prefix server-side and streams only the missing tail.
	partial := int64(0)
	if fi, serr := os.Stat(localPath); serr == nil {
		if !fi.Mode().IsRegular() {
			return errors.New("not a regular file — refused")
		}
		partial = max(fi.Size(), 0)
	}
	h := protocol.Hello{Session: "get", Name: remotePath, Offset: partial}
	h.OpID, err = freshOpID()
	if err != nil {
		return err
	}
	h.Ts = time.Now().Unix()
	var pay bytes.Buffer
	fw := protocol.NewFrameWriter(&pay)
	if err := fw.Write(protocol.TypeResponse, auth.Response(verifier, co.Transcript())); err != nil {
		return err
	}
	if err := fw.JSON(protocol.TypeHello, h); err != nil {
		return err
	}
	body, err := co.Body(pay.Bytes())
	if err != nil {
		return err
	}
	respBody, err := postOneShot(ctx, p, body)
	if err != nil {
		return err
	}
	frames, err := co.Finish(respBody)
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
	off := partial
	// The destination opens lazily at the offer: the offered name is joined
	// under a directory destination like the session download, and the local
	// partial is hashed but not re-received (session download parity).
	once := func() error {
		dest := localPath
		if fi, serr := os.Stat(localPath); serr == nil && fi.IsDir() {
			name, nerr := sanitizeDownloadName(offer.Name)
			if nerr != nil {
				return nerr
			}
			dest = filepath.Join(localPath, name)
		}
		var err error
		f, err = OpenPrivateFile(dest, os.O_RDWR|os.O_CREATE)
		if err != nil {
			return err
		}
		n := min(partial, offer.Size)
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
			if f != nil {
				_ = f.Close()
			}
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
					_ = f.Close()
					return err
				}
				_ = f.Close()
			}
			if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), done.SHA256) {
				return errors.New("sha256 mismatch")
			}
			if haveOffer && off != offer.Size {
				return fmt.Errorf("server streamed %d of %d bytes", off, offer.Size)
			}
			haveDone = true
		case protocol.TypeExit:
			if f != nil {
				_ = f.Close()
			}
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
			if f != nil {
				_ = f.Close()
			}
			return mapWireError(payload)
		default:
			return fmt.Errorf("expected file frames from server, got frame type 0x%02x", typ)
		}
	}
}
