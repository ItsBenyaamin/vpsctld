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

// maxHTTPBody bounds one request before authentication. A clear-transport
// one-shot carries a bounded run command — and since the one-shot put bulk
// extension (below), an entire staged upload whose whole sealed body still
// has to fit: the cap stays an order of magnitude under the config transfer
// cap so a budget-blocked peer cannot push unbounded memory through.
const maxHTTPBody = 64 << 20

// maxPreAuthHTTP caps concurrent unauthenticated one-shot body buffers.
// The full body must be buffered before authentication can run: the bulk
// put extension seals an entire staged upload (up to maxHTTPBody) into
// the one request, and the transcript HMAC covers the whole sealed
// payload — there is no authenticated prefix to stream from. So instead
// of lowering the per-request cap (which would break bulk put), the
// aggregate pre-auth memory is bounded: at most maxPreAuthHTTP bodies of
// maxHTTPBody may be in flight at once (4 × 64 MiB = 256 MiB worst case
// of pure garbage), held only until IK+HMAC verification completes.
// Excess concurrent probes are rejected immediately (503, no body read,
// no authFail burn — they never reached an authentication decision).
// Legitimate one-shot clients are effectively serial (single session
// slot), so 4 concurrent slots cover retries without headroom to abuse.
const maxPreAuthHTTP = 4

// acquirePreAuth takes one pre-auth body slot, or reports none free.
// The returned release is idempotent. A nil semaphore (a Core built as a
// struct literal in tests) means unbounded — mirroring how other Core
// gates degrade for hand-built cores.
func (c *Core) acquirePreAuth() (release func(), ok bool) {
	if c.preAuthSem == nil {
		return func() {}, true
	}
	select {
	case c.preAuthSem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-c.preAuthSem })
		}, true
	default:
		return nil, false
	}
}

// maxHTTPResponse bounds the buffered reply so a command cannot make the
// daemon hold arbitrary output in memory before it is sealed. One-shot get
// streams the whole offered file inside msg2, so this cap — not
// MaxTransferBytes — bounds what a one-shot download can carry.
const maxHTTPResponse = 64 << 20

// Phase deadlines for one one-shot request (H4): the body read and each
// response write are bounded so a stalled peer cannot park the handler,
// but there is deliberately NO overall Read/WriteTimeout on the server —
// those run from connection start and aborted legitimate long operations
// (a slow command, a bulk transfer) at 30s. serveHTTPClear clears the
// deadlines while the operation runs and arms a fresh write deadline for
// the reply. oneShotBodyTimeout is an IDLE deadline: resettingReader
// re-arms it on every successful body read, so a slow-but-progressing
// upload (a large bulk put over a thin path) is not aborted at an
// absolute 30s, while a peer that stops sending still hits it.
// Variables so tests can shrink them.
var (
	oneShotBodyTimeout  = 30 * time.Second
	oneShotWriteTimeout = 30 * time.Second
)

// resettingReader wraps a request body so each successful Read (n > 0)
// re-arms the connection read deadline one timeout into the future:
// progress resets the idle window, a true stall still expires it.
type resettingReader struct {
	r       io.Reader
	timeout time.Duration
	extend  func(time.Time) error
}

func (rr *resettingReader) Read(p []byte) (int, error) {
	n, err := rr.r.Read(p)
	if n > 0 && rr.extend != nil && rr.timeout > 0 {
		_ = rr.extend(time.Now().Add(rr.timeout))
	}
	return n, err
}

func (rr *resettingReader) Close() error {
	if c, ok := rr.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (c *Core) handleHTTPClear(ctx context.Context, conn net.Conn, br *bufio.Reader) error {
	// classification window over — the request/server timeouts take over.
	_ = conn.SetDeadline(time.Time{})
	// Wait for StateClosed, NOT handler return: net/http writes the
	// response after the handler returns — closing the conn there raced the
	// flush and produced bare-EOF failures (same class as the T12 gRPC
	// flake). The handler's phase deadlines (serveHTTPClear) bound a
	// stalled peer so the wait ends.
	done := make(chan struct{})
	var once sync.Once
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { c.serveHTTPClear(ctx, w, r) }),
		ReadHeaderTimeout: 5 * time.Second,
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
	// H4 phase deadlines (see oneShotBodyTimeout): bound the body read
	// and any early error reply, then clear both while the operation
	// itself runs — handler lifetime is the operation's, and the
	// operation has its own bounds. Best-effort: a ResponseWriter
	// without deadline support keeps the server's header timeout only.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(oneShotBodyTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(oneShotWriteTimeout))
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
	// S2: bound aggregate pre-auth buffering. Held from body read until
	// the transcript HMAC verifies below (released explicitly there, and
	// by this defer on every failure path). Rejected probes are NOT
	// authFail'd: no authentication was attempted, and burning budget
	// for a capacity drop would let garbage extend the block.
	releasePreAuth, ok := c.acquirePreAuth()
	if !ok {
		log.Printf("pre-auth http slots full: request from %s dropped", hostOf(r.RemoteAddr))
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	defer releasePreAuth()
	r.Body = &resettingReader{
		r:       http.MaxBytesReader(w, r.Body, maxHTTPBody),
		timeout: oneShotBodyTimeout,
		extend:  rc.SetReadDeadline,
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		c.authFail(hostOf(r.RemoteAddr)) // H1: oversize/aborted body = garbage probe
		return
	}
	// Body is in: refresh the write deadline for any auth-failure reply
	// below (the one at handler entry may be nearly spent on a slow body).
	_ = rc.SetWriteDeadline(time.Now().Add(oneShotWriteTimeout))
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
	h, rest, err := parseHTTPPayload(so.Transcript(), plaintext, c.verifier)
	if err != nil {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		log.Printf("authentication failed from %s: %v", hostOf(r.RemoteAddr), err)
		c.authFail(hostOf(r.RemoteAddr)) // H1: transcript HMAC failure
		return
	}
	// Authenticated (IK + transcript HMAC proven): the pre-auth slot is
	// free the moment verification passes — the buffered body that
	// remains is authenticated work under the session slot, not garbage
	// buffering. The deferred release above covers all failure paths.
	releasePreAuth()
	// The one-shot transfer bulk extension: a put session reads its
	// FileOffer/Chunk/Done frames from the client's leftover payload; a get
	// session synthesizes its resume ack from the Hello (the write-only
	// client cannot ship one) and files its chunks straight into the
	// response. run/shell keep the write-only rw (their one request has no
	// post-Hello frames).
	resp := &respConn{}
	rw := &oneShotDataConn{wr: resp, rd: bytes.NewReader(rest)}
	if h.Session == "get" {
		rw = &oneShotDataConn{wr: resp, rd: bytes.NewReader(rest), synth: oneShotFileAck(h.Offset)}
	}
	fw := newFrameWriter(resp)
	meta := ConnMeta{
		PassphraseOK: true, // HMAC(verifier, transcript) proven above
		HTTPCaller:   true,
		HasNoisePeer: true,
		NoisePeer:    peer,
		ClientIP:     hostOf(r.RemoteAddr),
	}
	// H4: clear the phase deadlines for the operation's lifetime, then
	// arm a fresh write deadline for the reply (below) so a peer that
	// stops reading still cannot park the flush forever.
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	// The operation must die with EITHER the mux shutdown (ctx) or the
	// client going away (r.Context(), cancelled by net/http when the
	// peer disconnects). With only the mux ctx a disconnected client
	// left a one-shot command running to completion (e.g. a sleep)
	// whose reply nobody reads. The watcher goroutine exits when
	// opCtx is cancelled on return (defer cancel).
	opCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-r.Context().Done():
			cancel()
		case <-opCtx.Done():
		}
	}()
	_ = c.serveAfterHello(connCtx{ctx: opCtx, fw: fw, rw: rw, h: h}, meta, msg1)

	_ = rc.SetWriteDeadline(time.Now().Add(oneShotWriteTimeout))
	body2, err := so.Respond(resp.Bytes())
	if err != nil {
		http.Error(w, "bad handshake state", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err := w.Write(body2); err != nil {
		log.Printf("http one-shot response write to %s failed: %v", hostOf(r.RemoteAddr), err)
	}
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
} // parseHTTPPayload validates the sealed payload frames: the transcript HMAC
// (auth as strong as the TLS challenge) then a strict Hello. The bytes after
// the Hello are returned as rest — one-shot put carries the transfer's
// FileOffer/Chunk/Done frames there, and serveHTTPClear replays them to the
// put handler from memory.
func parseHTTPPayload(transcript, plaintext, verifier []byte) (protocol.Hello, []byte, error) {
	var zero protocol.Hello
	r := bytes.NewReader(plaintext)
	typ, mac, err := protocol.ReadFrame(r)
	if err != nil {
		return zero, nil, fmt.Errorf("%w: response frame read: %w", errAuthFailed, err)
	}
	if typ != protocol.TypeResponse {
		return zero, nil, fmt.Errorf("%w: frame type=%#x, want response", errAuthFailed, byte(typ))
	}
	if !auth.Verify(verifier, transcript, mac) {
		// The expected value is never logged (audit L-1): auth logs must
		// not become an oracle for the verifier-derived HMAC.
		return zero, nil, fmt.Errorf("%w: hmac mismatch transcript=%x got=%x (len %d, want 32)",
			errAuthFailed, transcript, mac, len(mac))
	}
	typ, helloJSON, err := protocol.ReadFrame(r)
	if err != nil || typ != protocol.TypeHello {
		// err may be nil when only the type is wrong; %v keeps the message flat.
		return zero, nil, fmt.Errorf("%w: hello frame: type=%#x err=%v", errAuthFailed, byte(typ), err)
	}
	// Round-trip through ReadJSON so the strict Hello validation (op_id,
	// ts) is one code path for every transport.
	var buf bytes.Buffer
	if err := protocol.WriteFrame(&buf, protocol.TypeHello, helloJSON); err != nil {
		return zero, nil, err
	}
	var h protocol.Hello
	if err := protocol.ReadJSON(&buf, protocol.TypeHello, &h); err != nil {
		return zero, nil, err
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		return zero, nil, err
	}
	return h, rest, nil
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

// WatchLossFree reports that reader loss cannot happen — there is no live
// client socket to watch; session.watchLoss skips these conns so a one-shot
// reader winding down is never mistaken for a vanished peer.
func (r *respConn) WatchLossFree() bool { return true }

// oneShotDataConn is an http one-shot rw for the bulk put/get sessions: reads
// come from the client's leftover sealed payload frames, writes go into the
// one-shot response through the shared respConn so the whole reply is inside
// msg2. When the payload reader drains without FileDone (put truncated
// client-side or framing broke), reads hit EOF and the handler fails the way
// a vanished session client would. one-shot get reads nothing but its
// resume ack: it is synthesized from the Hello's offset (oneShotFileAck).
type oneShotDataConn struct {
	wr    *respConn
	rd    io.Reader
	synth []byte
}

func (r *oneShotDataConn) Read(p []byte) (int, error) {
	if len(r.synth) > 0 {
		n := min(len(r.synth), len(p))
		copy(p, r.synth[:n])
		r.synth = r.synth[n:]
		return n, nil
	}
	if r.rd != nil {
		return r.rd.Read(p)
	}
	return 0, io.EOF
}

func (r *oneShotDataConn) Write(p []byte) (int, error) { return r.wr.Write(p) }
func (r *oneShotDataConn) Close() error                { return nil }
func (r *oneShotDataConn) Bytes() []byte {
	return r.wr.Bytes()
}

// WatchLossFree: same as respConn — no client socket to watch.
func (r *oneShotDataConn) WatchLossFree() bool { return true }

// oneShotFileAck frames the resume ack a one-shot get synthesizes from the
// Hello (the write-only client cannot deliver a FileAck over the wire). It
// is the same TLS-session ack frame shape, so handleGet's normal read path
// receives it.
func oneShotFileAck(offset int64) []byte {
	var b bytes.Buffer
	if err := protocol.WriteJSON(&b, protocol.TypeFileAck, protocol.FileAck{Offset: offset}); err != nil {
		return nil
	}
	return b.Bytes()
}
