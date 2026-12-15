package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"vpscontroller/internal/protocol"
)

// The WebSocket branch behind the mux's TLS endpoint:
// the upgrade request itself classified us ('G'), the sniffed bytes are fed
// to a one-shot http.Server so websocket.Accept gets a real ResponseWriter,
// and the resulting message stream is wrapped back into the frame stream
// ServeConn already speaks.

func init() { setBranchWS((*Core).handleWS) }

// connMetaFromTLS builds the identity half of ConnMeta from a completed TLS
// handshake: NeedsChallenge always, plus the serial + SPKI pin
// extracted from the peer chain when one was presented.
func connMetaFromTLS(tlsConn *tls.Conn) ConnMeta {
	meta := ConnMeta{NeedsChallenge: true, ClientIP: hostOf(tlsConn.RemoteAddr().String())}
	st := tlsConn.ConnectionState()
	if len(st.PeerCertificates) > 0 {
		cert := st.PeerCertificates[0]
		serial, ok := peerSerialString(cert.SerialNumber)
		if !ok {
			// No serial and no SPKI pin (so the renew path cannot use
			// it either): authorized() then never admits this peer.
			log.Printf("rejecting peer certificate with out-of-range serial from %s", meta.ClientIP)
			return meta
		}
		meta.PeerSerial = serial
		if spki, err := x509.MarshalPKIXPublicKey(cert.PublicKey); err == nil {
			meta.PeerPub = spki
		}
	}
	return meta
}

// peerSerialString renders a certificate serial in the stored allowlist
// form (%032x, at most 128 bits). A nil, negative, or wider serial can
// never match a stored entry — formatting it anyway would be an opaque,
// silent identity mismatch — so it reports false and the caller refuses
// the peer loudly instead.
func peerSerialString(s *big.Int) (string, bool) {
	if s == nil || s.Sign() < 0 || s.BitLen() > 128 {
		return "", false
	}
	return fmt.Sprintf("%032x", s), true
}

// tlsUnderlying unwraps the mux's buffered wrappers to the *tls.Conn.
func tlsUnderlying(conn net.Conn) *tls.Conn {
	for {
		switch v := conn.(type) {
		case *tls.Conn:
			return v
		case *bufConn:
			conn = v.Conn
		default:
			return nil
		}
	}
}

// handleWS runs one established TLS connection through a single-request
// http.Server, then waits for the connection to finish — ServeConn may run
// for hours; handleConn's caps must not free the slot under it. Hijacked
// (session) connections finish when the handler returns; plain responses
// (426/403/404) finish on StateClosed, which net/http reaches only after
// flushing — closing on handler return would race that flush and drop the
// response.
func (c *Core) handleWS(ctx context.Context, conn net.Conn, br *bufio.Reader) error {
	var once sync.Once
	done := make(chan struct{})
	finish := func() { once.Do(func() { close(done) }) }

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.serveWS(ctx, w, r, conn) {
				finish()
			}
		}),
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed {
				// Also covers requests that die before the handler runs.
				finish()
			}
		},
	}
	srv.SetKeepAlivesEnabled(false)
	err := srv.Serve(newOneShotListener(&bufConn{Conn: conn, r: br}))
	<-done
	return err
}

// isWebSocketUpgrade reports whether r is a well-formed WebSocket upgrade.
// A plain GET (a probe, a browser navigation, a crawler) must never reach
// websocket.Accept: that would answer 426 plus Upgrade/Connection headers and
// reveal the path exists.
func isWebSocketUpgrade(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	upgrade := strings.TrimSpace(r.Header.Get("Upgrade"))
	if !strings.EqualFold(upgrade, "websocket") {
		return false
	}
	for _, token := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

// originAllowed applies the Origin rule shared by both WebSocket branches.
// An empty Origin is always accepted (older clients send none). The plain ws
// branch refuses every non-empty Origin — a browser cannot complete it and
// its identity is the client certificate, not Noise. The Noise branch also
// accepts the enrolled host's own browser-shaped origin, so a hardened client
// can look like any other page on the site.
func (c *Core) originAllowed(r *http.Request, noise bool) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if !noise || c.cfg.Host == "" {
		return false
	}
	return strings.EqualFold(origin, "https://"+c.cfg.Host)
}

// serveWS is the upgrade handler: /ws only, browsers (any Origin header)
// refused before the handshake, then the frame protocol over the message
// stream (the real client never sends Origin). Returns true
// when the connection was hijacked (session ran inside the handler).
func (c *Core) serveWS(ctx context.Context, w http.ResponseWriter, r *http.Request, conn net.Conn) bool {
	if r.URL.Path != c.wsPath() {
		http.NotFound(w, r)
		return false
	}
	// A non-upgrade request on the secret path gets the same neutral 404 as
	// any other path: the status must not prove the path exists.
	if !isWebSocketUpgrade(r) {
		http.NotFound(w, r)
		return false
	}
	// Noise (wss-carried) may present the browser-shaped Origin; the plain
	// ws branch keeps its empty-Origin rule (a browser cannot complete it,
	// and its identity is the client certificate, not Noise).
	noise := r.Header.Get("VPS-Noise") == "1"
	// Exact single-protocol gate: TLS-carried Noise is wsn, plain ws is ws.
	// Neutral 404 keeps path secrecy consistent with the refusals above.
	// This is before serveWSNClear so the TLS-carried noise path is gated
	// here once (the cleartext path is gated at the mux and calls
	// serveWSNClear directly — no double-gate inside it).
	if noise && !c.protoAllowed("wsn") {
		c.dropProtocol("wsn", hostOf(r.RemoteAddr))
		http.NotFound(w, r)
		return false
	}
	if !noise && !c.protoAllowed("ws") {
		c.dropProtocol("ws", hostOf(r.RemoteAddr))
		http.NotFound(w, r)
		return false
	}
	if !c.originAllowed(r, noise) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	// wss-carried Noise: the front only saw an ordinary TLS WebSocket
	// upgrade, while the frames carry an end-to-end Noise stream. Reuse the
	// wsn responder so both carriages share one identity path.
	if noise {
		return c.serveWSNClear(ctx, w, r, conn)
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return false
	}
	// coder/websocket defaults to a 32 KiB message limit; a FileChunk frame
	// is 64 KiB plus its offset prefix, so the default would kill the first
	// message of a large transfer with a 1009 close. One ws message is
	// exactly one protocol frame (wsConn.Write), so the frame ceiling is the
	// right bound.
	ws.SetReadLimit(protocol.MaxPayload + 5)
	meta := ConnMeta{NeedsChallenge: true, ClientIP: hostOf(conn.RemoteAddr().String())}
	if tc := tlsUnderlying(conn); tc != nil {
		meta = connMetaFromTLS(tc)
	}
	_ = c.ServeConn(ctx, newWSConn(ctx, ws, conn), meta)
	return true
}

// wsConn adapts a websocket.Conn to the stream ServeConn expects: Write is
// one binary message per frame; Read reassembles the byte stream across
// message boundaries (partial client frames across messages are normal —
// message stream). Deadlines pass through to the mux connection, which arms and
// clears the handshake window.
type wsConn struct {
	ctx context.Context
	ws  *websocket.Conn
	raw net.Conn
	buf []byte
}

func newWSConn(ctx context.Context, ws *websocket.Conn, raw net.Conn) *wsConn {
	return &wsConn{ctx: ctx, ws: ws, raw: raw}
}

func (w *wsConn) Read(p []byte) (int, error) {
	for len(w.buf) == 0 {
		typ, data, err := w.ws.Read(w.ctx)
		if err != nil {
			return 0, err
		}
		if typ == websocket.MessageBinary || typ == websocket.MessageText {
			w.buf = data
		}
	}
	n := copy(p, w.buf)
	w.buf = w.buf[n:]
	return n, nil
}

func (w *wsConn) Write(p []byte) (int, error) {
	if err := w.ws.Write(w.ctx, websocket.MessageBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// CloseNow: a graceful close waits for the peer's close frame, which a dead
// client never sends — the handler would wedge and leak the connection (the
// orphaned-session-slot bug).
func (w *wsConn) Close() error {
	err := w.ws.CloseNow()
	if w.raw != nil {
		_ = w.raw.Close()
	}
	return err
}

func (w *wsConn) SetDeadline(t time.Time) error      { return w.raw.SetDeadline(t) }
func (w *wsConn) SetReadDeadline(t time.Time) error  { return w.raw.SetReadDeadline(t) }
func (w *wsConn) SetWriteDeadline(t time.Time) error { return w.raw.SetWriteDeadline(t) }

// oneShotListener hands exactly one already-established connection to an
// http.Server, then reports the listener closed. Shared by the ws branch
// and the cleartext HTTP branch.
type oneShotListener struct {
	conn net.Conn

	mu        sync.Mutex
	delivered bool
	closed    bool
}

func newOneShotListener(c net.Conn) *oneShotListener {
	return &oneShotListener{conn: c}
}

func (l *oneShotListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.delivered || l.closed {
		return nil, net.ErrClosed
	}
	l.delivered = true
	return l.conn, nil
}

func (l *oneShotListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	return nil
}

func (l *oneShotListener) Addr() net.Addr { return l.conn.LocalAddr() }
