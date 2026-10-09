package server

import (
	"log"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/flynn/noise"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
)

// The cleartext HTTP branch behind the mux (spec §5.5/§5.6, plan T13): one
// POST = one fresh IK handshake + one sealed payload, fully stateless —
// sniffed from the mux's first byte before any TLS is attempted.

func init() { setBranchHTTP((*Core).handleHTTPClear) }

// maxHTTPBody bounds one request (spec §5.9: larger puts are split by the
// client into per-batch requests).
const maxHTTPBody = 64 << 20

func (c *Core) handleHTTPClear(ctx context.Context, conn net.Conn, br *bufio.Reader) error {
	// classification window over — the request/server timeouts take over.
	_ = conn.SetDeadline(time.Time{})
	// Wait for StateClosed, NOT handler return: net/http writes the
	// response after the handler returns — closing the conn there raced the
	// flush and produced bare-EOF failures (same class as the T12 gRPC
	// flake). Read/WriteTimeouts bound a stalled peer so the wait ends.
	done := make(chan struct{})
	var once sync.Once
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { c.serveHTTPClear(ctx, w, r) }),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed {
				once.Do(func() { close(done) })
			}
		},
	}
	srv.SetKeepAlivesEnabled(false)
	err := srv.Serve(newOneShotListener(&bufConn{Conn: conn, r: br}))
	<-done
	return err
}

// serveHTTPClear handles one one-shot request: seen-cache → IK → HMAC + ts →
// dispatch (spec §5.9 order). Responses are always framed protocol bytes
// inside msg2, except authentication failures where no shared key exists
// (wrong verifier) — those are plain HTTP statuses.
func (c *Core) serveHTTPClear(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || (r.URL.Path != "/" && r.URL.Path != "/exec") {
		http.NotFound(w, r) // neutral 404 — a garbage probe sees a boring server
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxHTTPBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	msg1, sealed, err := noiseconn.SplitHandshakeBody(body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	// Seen-cache first — zero Noise work, zero execution on replay
	// (spec §5.9 layer 1).
	if c.seen.hit(seenKey(msg1)) {
		http.Error(w, "authentication failed", http.StatusConflict)
		return
	}

	so, peer, err := c.acceptOneShot(msg1)
	if err != nil {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		log.Printf("authentication failed from %s", hostOf(r.RemoteAddr))
		return
	}
	plaintext, err := so.OpenRequest(sealed)
	if err != nil {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	h, err := parseHTTPPayload(so.Transcript(), plaintext, c.verifier)
	if err != nil {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		log.Printf("authentication failed from %s", hostOf(r.RemoteAddr))
		return
	}

	resp := &respConn{}
	fw := newFrameWriter(resp)
	meta := ConnMeta{
		PassphraseOK: true, // HMAC(verifier, transcript) proven above
		HTTPCaller:   true,
		HasNoisePeer: true,
		NoisePeer:    peer,
		ClientIP:     hostOf(r.RemoteAddr),
	}
	_ = c.serveAfterHello(ctx, fw, resp, meta, h, msg1)

	body2, err := so.Respond(resp.Bytes())
	if err != nil {
		http.Error(w, "bad handshake state", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(body2)
}

// serverNoise lazily loads keys/noise.key (one read per daemon, shared with
// the UDP listener in T14).
func (c *Core) serverNoise() (*noise.DHKey, error) {
	c.noiseOnce.Do(func() {
		k, err := pki.LoadServerNoisePriv(c.dataDir)
		if err != nil {
			c.noiseErr = err
			return
		}
		c.noisePriv = &noise.DHKey{Private: k.Bytes(), Public: k.PublicKey().Bytes()}
	})
	return c.noisePriv, c.noiseErr
}

func (c *Core) acceptOneShot(msg1 []byte) (*noiseconn.ServerOneShot, [32]byte, error) {
	var zero [32]byte
	static, err := c.serverNoise()
	if err != nil {
		return nil, zero, err
	}
	return noiseconn.NewServerOneShot(msg1, static, c.verifier)
}

// seenKey is the seen-cache key: SHA-256 of msg1's first 32 bytes (the
// client ephemeral — everything IK-keyed follows from it).
func seenKey(msg1 []byte) [32]byte {
	n := min(len(msg1), 32)
	return sha256.Sum256(msg1[:n])
}

// parseHTTPPayload validates the sealed payload frames: the transcript HMAC
// (auth as strong as the TLS challenge) then a strict Hello.
func parseHTTPPayload(transcript, plaintext, verifier []byte) (protocol.Hello, error) {
	var zero protocol.Hello
	r := bytes.NewReader(plaintext)
	typ, mac, err := protocol.ReadFrame(r)
	if err != nil || typ != protocol.TypeResponse || !auth.Verify(verifier, transcript, mac) {
		return zero, errAuthFailed
	}
	typ, helloJSON, err := protocol.ReadFrame(r)
	if err != nil || typ != protocol.TypeHello {
		return zero, errAuthFailed
	}
	// Round-trip through ReadJSON so the strict Hello validation (op_id,
	// ts) is one code path for every transport.
	var buf bytes.Buffer
	if err := protocol.WriteFrame(&buf, protocol.TypeHello, helloJSON); err != nil {
		return zero, err
	}
	var h protocol.Hello
	if err := protocol.ReadJSON(&buf, protocol.TypeHello, &h); err != nil {
		return zero, err
	}
	return h, nil
}

// respConn collects response frames in memory — the rw an http one-shot
// session writes into instead of a socket.
type respConn struct {
	buf bytes.Buffer
}

func (r *respConn) Read([]byte) (int, error) { return 0, io.EOF }
func (r *respConn) Write(p []byte) (int, error) {
	return r.buf.Write(p)
}
func (r *respConn) Close() error  { return nil }
func (r *respConn) Bytes() []byte { return r.buf.Bytes() }
