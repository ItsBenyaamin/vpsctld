// Package server implements the vpsctld session core: transport-agnostic
// challenge authentication, allowlist checks, single-session admission, at-
// most-once operation dedup, and the session handlers.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/config"
	"vpscontroller/internal/hardening"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/protocol"
)

// ConnMeta is what the listener proved or knows before ServeConn runs.
// TLS listeners set NeedsChallenge + PeerSerial + PeerPub (SPKI from the
// verified chain); the noise listener (http) proves the HMAC itself and
// sets PassphraseOK (+ the handshake-extracted NoisePeer static).
type ConnMeta struct {
	NeedsChallenge bool
	PassphraseOK   bool
	PeerSerial     string
	PeerPub        []byte
	NoisePeer      [32]byte
	HasNoisePeer   bool
	HTTPCaller     bool   // http one-shot: session-kind matrix forbids shell
	ClientIP       string // source IP for auth-event logging
}

// hostOf extracts the host part of an "ip:port" string for auth logs.
func hostOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// challengeWhy explains a failed challenge response for the auth log
// (the reason never reaches the peer): a read error, a wrong
// frame type, or the HMAC mismatch itself with nonce + received value
// hexed. The EXPECTED response is deliberately never logged (audit L-1):
// auth logs must not become an oracle for the verifier-derived value, and
// lengths alone diagnose a wrong-length response.
func challengeWhy(verifier, nonce []byte, typ protocol.Type, resp []byte, err error) string {
	if err != nil {
		return "read error: " + err.Error()
	}
	if typ != protocol.TypeResponse {
		return fmt.Sprintf("frame type=%#x, want response", byte(typ))
	}
	return fmt.Sprintf("hmac mismatch nonce=%x got=%x (len %d, want 32)",
		nonce, resp, len(resp))
}

var (
	errAuthFailed    = errors.New("authentication failed")
	errNotAuthorized = errors.New("device not authorized")
	errBusy          = errors.New("server busy — another session is active")
	errEnrollClosed  = errors.New("enrollment closed")
	errStale         = errors.New("stale request")
	errBudgetBlocked = errors.New("budget blocked — unauthenticated peer")
	errShellHTTP     = errors.New("shell not allowed")
)

// freshnessWindow is the allowed |now − ts| skew.
const freshnessWindow = 60

// Core serves connections. All ephemeral state (throttle counters, op cache,
// the single session slot) is bounded, in-memory, and lost on restart
type Core struct {
	cfg      *config.Server // settings snapshot; allowlist reads always re-load
	verifier []byte         // pre-derived 32B Argon2id key — no KDF per conn
	dataDir  string
	ops      *opCache
	slots    chan struct{}
	throttle *auth.Throttle
	budget   *auth.Budget
	cfgMu    sync.Mutex // guards cfg.Authorized write-through

	// Mux gates: concurrent-connection caps, the
	// handshake-window semaphore, and its observed peak (test-visible).
	connMu sync.Mutex
	conns  map[string]int
	total  int
	hsSem  chan struct{}
	hsAct  atomic.Int64
	hsPeak atomic.Int64

	// preAuthSem bounds concurrent UNAUTHENTICATED cleartext-HTTP body
	// buffering: serveHTTPClear must read+buffer up to maxHTTPBody
	// (64 MiB, needed by the one-shot bulk put whose whole sealed file is
	// in the body) BEFORE Noise IK/HMAC proves the peer — the HMAC covers
	// the full transcript, so a two-tier read cannot authenticate a
	// prefix and stream the rest. The semaphore caps total in-flight
	// pre-auth buffering at maxPreAuthHTTP * maxHTTPBody regardless of
	// how many source IPs probe concurrently; a slot is held only from
	// body read until the HMAC verifies (or the attempt fails).
	preAuthSem chan struct{}

	// shellCwd remembers the working directory of a dropped shell, keyed by
	// Hello.ShellID, so its reconnect starts where the old PTY was. Bounded
	// and in-memory by design — a daemon restart forgets it (the daemon owns
	// the shells anyway).
	cwdMu   sync.Mutex
	cwdMemo map[string]shellCwdEntry

	// shells parks PTYs whose transport died, keyed by Hello.ShellID
	// (shellpark.go): a reconnect reattaches to the live shell instead of
	// losing it with the link.
	shells shellRegistry

	// http: handshake seen-cache and the
	// lazily loaded server Noise static (keys/noise.key).
	seen      *seenCache
	noiseOnce sync.Once
	noisePriv *noise.DHKey
	noiseErr  error
}

// NewCore builds the daemon core. verifier is the pre-derived 32-byte
// Argon2id output (config.LoadVerifier / auth.KDF in tests).
func NewCore(cfg *config.Server, verifier []byte, dataDir string) *Core {
	cfg.ApplyDefaults()
	return &Core{
		cfg:        cfg,
		verifier:   verifier,
		dataDir:    dataDir,
		ops:        newOpCache(),
		slots:      make(chan struct{}, cfg.MaxSessions),
		throttle:   auth.NewThrottle(5, time.Minute),
		budget:     auth.NewBudget(30, time.Minute),
		conns:      make(map[string]int),
		hsSem:      make(chan struct{}, cfg.MaxHandshakes),
		preAuthSem: make(chan struct{}, maxPreAuthHTTP),
		seen:       newSeenCache(1024, 2*time.Minute),
		cwdMemo:    make(map[string]shellCwdEntry, 8),
	}
}

// protoAllowed reports whether the server listens on kind. A nil config or
// a DefaultProtocol of ""/"all" allows every transport (back-compat); a
// named protocol allows only that one — every other transport is dropped.
func (c *Core) protoAllowed(kind string) bool {
	if c == nil || c.cfg == nil {
		return true
	}
	switch c.cfg.DefaultProtocol {
	case "", "all":
		return true
	default:
		return c.cfg.DefaultProtocol == kind
	}
}

// listenProtocols names the transport set this server listens on, for log
// lines: all five when unpinned, otherwise the single named protocol.
func (c *Core) listenProtocols() string {
	if c == nil || c.cfg == nil {
		return "all five (tcp/ws/grpc/wsn/http)"
	}
	switch c.cfg.DefaultProtocol {
	case "", "all":
		return "all five (tcp/ws/grpc/wsn/http)"
	default:
		return c.cfg.DefaultProtocol
	}
}

// dropProtocol logs one dropped-transport line (per-connection, like the
// authFail logging): `protocol <kind> from <ip> dropped: server listens
// for <x> only`.
func (c *Core) dropProtocol(kind, ip string) {
	log.Printf("protocol %s from %s dropped: server listens for %s only", kind, ip, c.listenProtocols())
}

// wsPath is the one upgrade path every WebSocket branch accepts. Older
// configs predate the field and mean the historical /ws.
func (c *Core) wsPath() string {
	if c.cfg != nil && c.cfg.WSPath != "" {
		return c.cfg.WSPath
	}
	return "/ws"
}

// authFail records one failed authentication attempt against the per-IP
// throttle and the global auth budget. Every reject path in
// transports that reach the challenge must call this — grep 'authFail' to
// audit coverage. Without it an unauthenticated peer burns unbounded CPU
// (challenge verify) and handshake-window slots with zero accounting.
// Loopback keys skip the per-IP half: behind a same-host proxy every client
// shares that address, so throttling it would let one attacker lock out
// every legitimate client. The global budget still
// burns for everyone.
func (c *Core) authFail(ip string) {
	// While the global budget is already blocked, recording is a no-op
	// : blocked-state probes must neither burn the per-IP throttle
	// nor re-arm/extend the backoff — the block expires on its own
	// schedule or is cleared by a legitimate success. Budget.Fail and
	// Throttle.Fail enforce the same rule at their own layer as a
	// backstop for direct callers. This guard is what makes every
	// listen_mux/http/core call site blocked-safe without each having
	// to remember to check first.
	if !c.budget.Allow() {
		return
	}
	if !isLoopback(ip) {
		c.throttle.Fail(ip)
	}
	c.budget.Fail()
}

// authSucceed clears the IP's failure state and the global budget block
// after authentication AND authorization (invariant 8:
// availability-first — a legitimate success proves the block is harming the
// real operator; a revoked or unlisted device must not clear it).
func (c *Core) authSucceed(ip string) {
	if !isLoopback(ip) {
		c.throttle.Succeed(ip)
	}
	c.budget.Succeed()
}

// ServeConn runs the full frame protocol on rw (order):
// deadline → challenge → Hello(+ts) → enroll | identity gate → session
// matrix → slot → Ack+dedup → dispatch. rw is always closed on return.
func (c *Core) ServeConn(ctx context.Context, rw io.ReadWriteCloser, meta ConnMeta) error {
	// Everything below reads and writes through this wrapper, so the same
	// handle can switch to hardened framing right after the Ack without the
	// transport code knowing about it. It is byte-transparent until then.
	rw = hardening.Wrap(rw)
	defer rw.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	fw := newFrameWriter(rw)
	defer fw.stopIdle()

	// H1 (budget-blocked admission): while the global failure budget is
	// blocked, the only peers that proceed are ones that already prove an
	// allowlisted identity — unauthenticated probes are starved of
	// challenge/session work while a legitimate cert holder gets through
	// and clears the block via authSucceed below (invariant 6,
	// availability-first). Silent close, like every other pre-challenge
	// drop, and NOT recorded again — a blocked-state drop must never
	// extend the block. Bootstrap enrollment rides the same gate: with
	// the budget blocked it waits for the window to expire or an
	// authorized device to clear the block first.
	if !c.budget.Allow() && !c.authorized(meta) {
		log.Printf("budget blocked: unauthenticated connection from %s dropped", meta.ClientIP)
		return errBudgetBlocked
	}

	// 1. bounded handshake window
	dl, _ := rw.(deadlineSetter)
	setDeadline(dl, time.Now().Add(time.Duration(c.cfg.HandshakeSec)*time.Second))

	// 2. transport auth proof
	var nonce []byte
	if meta.NeedsChallenge {
		nonce = make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		if err := fw.write(protocol.TypeChallenge, nonce); err != nil {
			return err
		}
		typ, resp, err := protocol.ReadFrame(rw)
		fw.touch()
		if err != nil || typ != protocol.TypeResponse || !auth.Verify(c.verifier, nonce, resp) {
			_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "authentication failed"})
			log.Printf("authentication failed from %s: %s", meta.ClientIP, challengeWhy(c.verifier, nonce, typ, resp, err))
			c.authFail(meta.ClientIP) // a failed challenge burns throttle + budget
			return errAuthFailed
		}
	} else if !meta.PassphraseOK {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "authentication failed"})
		log.Printf("authentication failed from %s: transport proved no passphrase (http=%v noise=%v serial=%q)",
			meta.ClientIP, meta.HTTPCaller, meta.HasNoisePeer, meta.PeerSerial)
		c.authFail(meta.ClientIP)
		return errAuthFailed
	}

	// 3. Hello: ≤4 KiB strict JSON, op_id validated in protocol.ReadJSON,
	// freshness required
	var h protocol.Hello
	if err := protocol.ReadJSON(rw, protocol.TypeHello, &h); err != nil {
		return err
	}
	fw.touch()

	// handshake done: clear the deadline, arm the idle watchdog
	setDeadline(dl, time.Time{})
	fw.armIdle(rw, time.Duration(c.cfg.IdleSec)*time.Second)

	return c.serveAfterHello(connCtx{ctx: ctx, fw: fw, rw: rw, h: h, nonce: nonce}, meta, nil)
}

// connCtx is the per-connection bundle every post-Hello handler needs.
type connCtx struct {
	ctx   context.Context
	fw    *frameWriter
	rw    io.ReadWriteCloser
	entry *opEntry
	h     protocol.Hello
	nonce []byte
	// release frees the single session slot. It is idempotent and set by
	// serveAfterHello after admission; handlers whose result the client acts
	// on immediately (renew) call it before their first response frame so a
	// follow-up session cannot race the deferred release.
	release func()
}

// serveAfterHello is everything ServeConn does after the Hello frame —
// freshness, enroll, identity gate, session matrix, the single slot, Ack +
// dedup, dispatch — reached by every transport. TLS passes msg1 = nil (the
// challenge nonce binds the presentation); http passes the presenting
// request bytes so a byte-identical replay is rejected even with a fresh ts
func (c *Core) serveAfterHello(cc connCtx, meta ConnMeta, msg1 []byte) error {
	h := cc.h
	if deltaSec(time.Now().Unix(), h.Ts) > freshnessWindow {
		_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "stale request"})
		c.authFail(meta.ClientIP) // post-challenge rejects also burn
		return errStale
	}

	// 4. enroll path: passphrase-proven only; bypasses both the identity
	// gate (bootstrap: no cert exists yet) and the session slot (bounded:
	// one CSR, one response —)
	if h.Session == "enroll" {
		// HTTP enrollment carries no challenge nonce; refuse it rather than
		// accept an unbound proof.
		if len(cc.nonce) == 0 || !auth.VerifyEnrollProof(c.verifier, cc.nonce, &h) {
			_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "authentication failed"})
			log.Printf("authentication failed from %s: enrollment proof mismatch", meta.ClientIP)
			c.authFail(meta.ClientIP)
			return errAuthFailed
		}
		c.authSucceed(meta.ClientIP)
		return c.handleEnroll(cc.fw, h, meta.ClientIP)
	}

	// 5. identity gate — allowlist re-read from disk on every connection
	// (SPKI pin for TLS, handshake-static for noise)
	if !c.authorized(meta) {
		_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "device not authorized"})
		log.Printf("device not authorized from %s serial=%q", meta.ClientIP, meta.PeerSerial)
		c.authFail(meta.ClientIP) // revoked-device retries must burn too
		return errNotAuthorized
	}
	// Only an authorized identity clears the failure counters. Clearing at
	// challenge time let an authenticated-but-revoked device erase a block.
	c.authSucceed(meta.ClientIP)

	// 6. session-kind matrix
	switch h.Session {
	case "shell":
		if meta.HTTPCaller {
			_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "shell not allowed"})
			return errShellHTTP
		}
	case "renew":
		// Certificate renewal is TLS-only: the handshake-extracted SPKI is
		// the identity being refreshed. The noise-only http transport
		// has no client cert to renew.
		if meta.HTTPCaller || len(meta.PeerPub) == 0 {
			_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "unknown session"})
			return errors.New("renew requires a certificate-authenticated connection")
		}
	case "run", "put", "get":
	default:
		_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "unknown session"})
		return fmt.Errorf("unknown session %q", h.Session)
	}

	// 7. single session slot (enroll already bypassed above): taken →
	// exact busy string, close, no failover. A shell
	// reconnect may arrive before the daemon has noticed the old transport
	// died (the client detects a blackhole in seconds, the liveness watchdog
	// takes longer): that stale attachment is evicted — it parks its PTY and
	// frees the slot — instead of the reattach being refused as busy.
	if h.Session == "shell" && h.ShellID != "" {
		c.evictShell(h.ShellID)
	}
	release, ok := c.acquireSlot()
	if !ok && h.Session == "shell" && h.ShellID != "" {
		release, ok = c.acquireSlotWithin(shellEvictGrace)
	}
	if !ok {
		_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "server busy — another session is active"})
		log.Printf("session busy — rejected %s from %s", h.Session, meta.ClientIP)
		return errBusy
	}
	var releaseOnce sync.Once
	releaseSlot := func() { releaseOnce.Do(release) }
	defer releaseSlot()
	cc.release = releaseSlot
	log.Printf("session %s ok from %s serial=%q", h.Session, meta.ClientIP, meta.PeerSerial)

	// 8. Ack + at-most-once dedup: first sight owns execution;
	// duplicates wait for completion and replay the recorded frames
	entry, isNew := c.ops.lookupOrReserve(h.OpID)
	if isNew {
		// the owner must finish even when the Ack write or the
		// hardened Enable below fails — registering the finish here,
		// before either can return, keeps a waiter from parking on
		// entry.done forever. A duplicate (isNew == false) must NOT
		// finish someone else's entry.
		defer entry.finish()
	}
	if len(msg1) > 0 && !entry.setMsg1(sha256.Sum256(msg1)) {
		_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "authentication failed"})
		log.Printf("authentication failed from %s: msg1 replay rejected (session=%s op=%s)", meta.ClientIP, h.Session, h.OpID)
		c.authFail(meta.ClientIP)
		return errAuthFailed
	}
	// Hardened framing (hf1) is opt-in and advertised only when this
	// transport can supply a channel binding both ends can compute; the
	// switch happens immediately after the Ack, at a stream offset both
	// peers agree on (an older client ignores the cap and stays legacy).
	ack := protocol.Ack{OpID: h.OpID}
	hardened := c.cfg != nil && c.cfg.Hardened
	if hardened {
		if _, err := hardening.BindingOf(cc.rw); err != nil {
			hardened = false
		}
	}
	if hardened {
		ack.Caps = []string{protocol.CapHardened}
	}
	if err := cc.fw.json(protocol.TypeAck, ack); err != nil {
		return err
	}
	if hardened {
		hc, ok := cc.rw.(*hardening.Conn)
		if !ok {
			return errors.New("hardened framing: connection is not wrapped")
		}
		if err := hc.Enable(false, noiseconn.DefaultHardenedOptions()); err != nil {
			log.Printf("hardened framing failed from %s: %v", meta.ClientIP, err)
			return err
		}
		log.Printf("hardened framing on from %s (%s)", meta.ClientIP, h.Session)
	}
	if !isNew {
		if h.Session == "shell" {
			_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "duplicate session id"})
			return errors.New("duplicate session id")
		}
		select {
		case <-entry.done:
		case <-cc.ctx.Done():
			return cc.ctx.Err()
		}
		cc.fw.touch()
		if entry.isUncacheable() {
			_ = cc.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "connection lost — command was executed"})
			return errors.New("connection lost — command was executed")
		}
		return entry.replayTo(cc.rw)
	}
	cc.entry = entry
	// H2/H3: bind the entry to the frame writer so every json/write
	// frame a handler emits (Error refusals, transfer Offer/chunk/
	// FileDone frames, the renew cert) is recorded for replay. Frames
	// sent before this point (Challenge, Ack, pre-dispatch errors) are
	// not part of the op result and stay unrecorded; the raw path below
	// keeps its explicit recording (run/shell sinks, writeExit) so
	// nothing is recorded twice.
	cc.fw.entry = entry

	// 9. dispatch — handlers always write exactly one TypeExit
	switch h.Session {
	case "shell":
		return c.shell(cc)
	case "run":
		return c.run(cc)
	case "put":
		return c.handlePut(cc)
	case "get":
		return c.handleGet(cc)
	case "renew":
		return c.handleRenew(cc, meta)
	}
	return errors.New("unreachable")
}

// authorized re-reads config.json (fresh — never a cached snapshot) and
// applies the identity rules: a TLS peer must match its SPKI pin; a noise
// peer must match the handshake-extracted static; a peer with no identity at
// all is never admitted (the application-level cert gate behind
// VerifyIfGiven, invariant 1).
func (c *Core) authorized(meta ConnMeta) bool {
	live, err := config.Load(c.dataDir)
	if err != nil {
		return false // fail closed
	}
	switch {
	case meta.PeerSerial != "":
		return live.IsAuthorized(meta.PeerSerial, meta.PeerPub)
	case meta.HasNoisePeer:
		return live.HasNoisePeer(meta.NoisePeer)
	default:
		return false
	}
}

func (c *Core) acquireSlot() (func(), bool) {
	select {
	case c.slots <- struct{}{}:
		return func() { <-c.slots }, true
	default:
		return nil, false
	}
}

// acquireSlotWithin retries acquireSlot for a short window. The slot is
// released by a deferred call right after the previous handler returns, so a
// reconnect that just evicted that handler can still lose the race by
// microseconds — and "server busy" is fatal for a shell.
func (c *Core) acquireSlotWithin(d time.Duration) (func(), bool) {
	deadline := time.Now().Add(d)
	for {
		if release, ok := c.acquireSlot(); ok {
			return release, true
		}
		if !time.Now().Before(deadline) {
			return nil, false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type deadlineSetter interface{ SetDeadline(time.Time) error }

type idleCloser interface{ CloseOnIdle() error }

// closeOnIdle uses the transport's teardown hook when it has one: gRPC's
// Close is intentionally a no-op so final frames can flush, so calling it
// from the idle timer would leave the session alive forever.
func closeOnIdle(c io.Closer) {
	if ic, ok := c.(idleCloser); ok {
		_ = ic.CloseOnIdle()
		return
	}
	_ = c.Close()
}

// setDeadline is a no-op when the stream has no deadline support (it
// defines the handshake/idle windows in terms of them).
func setDeadline(d deadlineSetter, t time.Time) {
	if d != nil {
		_ = d.SetDeadline(t)
	}
}

func deltaSec(a, b int64) int64 {
	if a > b {
		return a - b
	}
	return b - a
}

// frameWriter serializes frame writes and drives the idle watchdog: any
// write (or explicit touch after a read) resets the close-on-idle timer.
type frameWriter struct {
	w io.Writer

	// entry, when bound (serveAfterHello, owner only), records every
	// write/json frame for op-cache replay. Bound once before dispatch,
	// read-only afterwards. raw frames are NOT recorded here — their
	// callers (run/shell sinks, writeExit) record explicitly.
	entry *opEntry

	mu     sync.Mutex
	timer  *time.Timer
	idle   time.Duration
	tmu    sync.Mutex
	closer io.Closer
}

func newFrameWriter(w io.Writer) *frameWriter { return &frameWriter{w: w} }

// recordableFrame reports whether a write/json frame belongs to the op
// result a duplicate should replay. Excluded: liveness (Pong), framing
// handshake (Ack, Challenge — sent before an entry is bound anyway), and
// FileAck — the put resume handshake: replaying it would make a
// duplicate re-stream chunks into a server that only replays, while the
// verdict frames (Error, Exit) already tell it the outcome.
func recordableFrame(t protocol.Type) bool {
	switch t {
	case protocol.TypePong, protocol.TypeAck, protocol.TypeChallenge, protocol.TypeFileAck:
		return false
	}
	return true
}

func (f *frameWriter) write(t protocol.Type, payload []byte) error {
	b, err := protocol.EncodeFrame(t, payload)
	if err != nil {
		return err
	}
	// hold f.mu across BOTH the wire write and the op-cache record.
	// Recording after raw() released f.mu let a concurrent writer slip its
	// frame between this write and this record, so wire order and replay
	// order diverged (a duplicate would replay frames in the wrong order).
	// Encoding above stays outside the lock (pure); the entry lock taken by
	// record is brief, in-memory, and never calls back into the writer, so
	// there is no lock inversion with the raw callers below, which record
	// explicitly after raw returns and never hold f.mu while recording.
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.writeAllLocked(b); err != nil {
		return err
	}
	if f.entry != nil && recordableFrame(t) {
		f.entry.record(b)
	}
	return nil
}

func (f *frameWriter) json(t protocol.Type, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return f.write(t, b)
}

// raw writes pre-encoded framed bytes (record-once/send-once semantics).
// Callers (run/shell sinks, writeExit) record explicitly after raw returns.
func (f *frameWriter) raw(b []byte) error {
	_, err := f.rawN(b)
	return err
}

// rawN is raw plus the byte count actually written. A writer may consume
// part of a frame and then error (a TCP conn dying mid-write); callers that
// requeue unwritten work (the parked-shell flush) need the count to tell
// "nothing went out — safe to retry whole" from "a prefix is on the wire —
// replaying the whole frame would duplicate that prefix and desync the
// stream". In-memory writers (respConn's buffer) never partial-write, but
// the contract holds for them too: n == len(b) on success.
func (f *frameWriter) rawN(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writeAllLocked(b)
}

// writeAllLocked writes all of b, assuming f.mu is held. It loops over
// short writes that report no error (a contract-violating writer would
// otherwise silently truncate a frame) and stops at the first error,
// returning how many bytes were consumed before it.
func (f *frameWriter) writeAllLocked(b []byte) (int, error) {
	written := 0
	for written < len(b) {
		n, err := f.w.Write(b[written:])
		if n > 0 {
			written += n
			if written > len(b) {
				written = len(b)
			}
		}
		if err != nil {
			return written, err
		}
		if n <= 0 {
			return written, io.ErrShortWrite
		}
	}
	// The write completed, so taking tmu cannot stall a writer; without it,
	// a late write from a helper goroutine (a pong, a shell replay) races
	// stopIdle when the session returns.
	f.tmu.Lock()
	f.touchLocked()
	f.tmu.Unlock()
	return written, nil
}

// armIdle closes the connection after idle of no activity (:
// 10-min idle timeout).
func (f *frameWriter) armIdle(closer io.Closer, idle time.Duration) {
	f.tmu.Lock()
	defer f.tmu.Unlock()
	f.closer = closer
	f.idle = idle
	f.timer = time.AfterFunc(idle, func() { closeOnIdle(closer) })
}

// touch resets the idle timer; lock-free so a blocked write can never stall
// a reader that is only marking activity.
func (f *frameWriter) touch() {
	f.tmu.Lock()
	defer f.tmu.Unlock()
	f.touchLocked()
}

func (f *frameWriter) touchLocked() {
	if f.timer != nil {
		f.timer.Reset(f.idle)
	}
}

// boundWrite bounds the next write on the transport when it has deadlines.
// Streaming handlers arm it per chunk so a client that vanished mid-download
// cannot park a write in the kernel forever (the idle timer only closes a
// connection between writes, never during one).
func (f *frameWriter) boundWrite(d time.Duration) {
	if c, ok := f.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = c.SetWriteDeadline(time.Now().Add(d))
	}
}

// boundWriteNow is boundWrite(0) reporting whether the transport honored
// it, so detach can log when a wedged flush may only be released by the
// transport's own timeouts instead of silently assuming prompt exit.
func (f *frameWriter) boundWriteNow() bool {
	c, ok := f.w.(interface{ SetWriteDeadline(time.Time) error })
	if !ok {
		return false
	}
	_ = c.SetWriteDeadline(time.Now())
	return true
}

func (f *frameWriter) stopIdle() {
	f.tmu.Lock()
	defer f.tmu.Unlock()
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
}
