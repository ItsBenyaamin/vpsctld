package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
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

// maxHTTPBody bounds one request before authentication. The clear transport
// only carries short run commands; large file bodies use the TLS sessions.
const maxHTTPBody = 1 << 20

// maxHTTPResponse bounds the buffered reply so a command cannot make the
// daemon hold arbitrary output in memory before it is sealed.
const maxHTTPResponse = 16 << 20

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
		http.NotFound(w, r) // neutral 404 — a garbage probe sees a boring server.
		// Deliberately NOT authFail (H1): Internet-wide path scanners hit
		// every address with GETs; recording those would let the whole
		// Internet drain the global budget and lock the operator out.
		// Failure accounting starts where a request could have
		// authenticated.
		return
	}
	// H1 (budget-blocked admission): while the global failure budget is
	// blocked, cleartext HTTP — which carries no certificate — is starved
	// before the body is even read. Legit clients fail over to a TLS
	// transport, where the identity bypass in ServeConn lets them through
	// and their success clears the block. Not recorded again: a
	// blocked-state drop must not extend the block.
	if !c.budget.Allow() {
		log.Printf("budget blocked: request from %s dropped", hostOf(r.RemoteAddr))
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxHTTPBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		c.authFail(hostOf(r.RemoteAddr)) // H1: oversize/aborted body = garbage probe
		return
	}
	msg1, sealed, err := noiseconn.SplitHandshakeBody(body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		c.authFail(hostOf(r.RemoteAddr)) // H1: malformed body counts against the budget
		return
	}

	// Seen-cache first — zero Noise work, zero execution on replay
	// (spec §5.9 layer 1).
	if c.seen.hit(seenKey(msg1)) {
		// H1: a byte-identical msg1 can only be a replay — clients mint a
		// fresh ephemeral per attempt and never resend identical bytes —
		// so it burns an attempt like any other reject.
		http.Error(w, "authentication failed", http.StatusConflict)
		c.authFail(hostOf(r.RemoteAddr))
		return
	}

	so, peer, err := c.acceptOneShot(msg1)
	if err != nil {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		log.Printf("authentication failed from %s: bad ik msg1: %v", hostOf(r.RemoteAddr), err)
		c.authFail(hostOf(r.RemoteAddr)) // H1: bad IK msg1 = one burned attempt
		return
	}
	plaintext, err := so.OpenRequest(sealed)
	if err != nil {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		c.authFail(hostOf(r.RemoteAddr)) // H1: sealed payload fails to open
		return
	}
	h, err := parseHTTPPayload(so.Transcript(), plaintext, c.verifier)
	if err != nil {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		log.Printf("authentication failed from %s: %v", hostOf(r.RemoteAddr), err)
		c.authFail(hostOf(r.RemoteAddr)) // H1: transcript HMAC failure
		return
	}
	// The transcript HMAC is this transport's challenge equivalent: clear
	// both failure counters (spec §4 invariant 8 — availability-first),
	// exactly like the TLS challenge path does in ServeConn.
	c.authSucceed(hostOf(r.RemoteAddr))

	resp := &respConn{}
	fw := newFrameWriter(resp)
	meta := ConnMeta{
		PassphraseOK: true, // HMAC(verifier, transcript) proven above
		HTTPCaller:   true,
		HasNoisePeer: true,
		NoisePeer:    peer,
		ClientIP:     hostOf(r.RemoteAddr),
	}
	_ = c.serveAfterHello(connCtx{ctx: ctx, fw: fw, rw: resp, h: h}, meta, msg1)

	body2, err := so.Respond(resp.Bytes())
	if err != nil {
		http.Error(w, "bad handshake state", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(body2)
}

// serverNoise lazily loads keys/noise.key (one read per daemon).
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
	if err != nil {
		return zero, fmt.Errorf("%w: response frame read: %w", errAuthFailed, err)
	}
	if typ != protocol.TypeResponse {
		return zero, fmt.Errorf("%w: frame type=%#x, want response", errAuthFailed, byte(typ))
	}
	if !auth.Verify(verifier, transcript, mac) {
		want := auth.Response(verifier, transcript)
		return zero, fmt.Errorf("%w: hmac mismatch transcript=%x want=%x got=%x (len %d vs %d)",
			errAuthFailed, transcript, want, mac, len(want), len(mac))
	}
	typ, helloJSON, err := protocol.ReadFrame(r)
	if err != nil || typ != protocol.TypeHello {
		// err may be nil when only the type is wrong; %v keeps the message flat.
		return zero, fmt.Errorf("%w: hello frame: type=%#x err=%v", errAuthFailed, byte(typ), err)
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
	if r.buf.Len()+len(p) > maxHTTPResponse {
		return 0, fmt.Errorf("http response exceeds %d bytes", maxHTTPResponse)
	}
	return r.buf.Write(p)
}
func (r *respConn) Close() error  { return nil }
func (r *respConn) Bytes() []byte { return r.buf.Bytes() }
