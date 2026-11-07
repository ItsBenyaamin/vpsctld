package server

import (
	"bufio"
	"context"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/protocol"
)

// The cleartext Noise-WebSocket branch (wsn design §1): GET /ws (no TLS,
// empty Origin) → Noise IK inside the frames → the shared ServeConn
// pipeline. Survives TLS-terminating proxies; the proxy holds no key and
// no identity power — the IK static pin + passphrase challenge gate the
// session end-to-end.

func init() { setBranchWSN((*Core).handleWSNClear) }

// handleWSNClear mirrors handleWS: one upgrade request per connection, the
// session runs inside the hijacked handler, and we wait for it — the mux
// caps must not free the slot under a live session.
func (c *Core) handleWSNClear(ctx context.Context, conn net.Conn, br *bufio.Reader) error {
	_ = conn.SetDeadline(time.Time{}) // classification window over
	var once sync.Once
	done := make(chan struct{})
	finish := func() { once.Do(func() { close(done) }) }
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.serveWSNClear(ctx, w, r, conn) {
				finish()
			}
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed {
				finish()
			}
		},
	}
	srv.SetKeepAlivesEnabled(false)
	err := srv.Serve(newOneShotListener(&bufConn{Conn: conn, r: br}))
	<-done
	return err
}

// serveWSNClear upgrades, runs the Noise IK responder, then hands the
// encrypted stream to the shared session pipeline with a noise identity.
func (c *Core) serveWSNClear(ctx context.Context, w http.ResponseWriter, r *http.Request, conn net.Conn) bool {
	if r.Method != http.MethodGet || r.URL.Path != c.wsPath() {
		http.NotFound(w, r)
		return false
	}
	// Same neutral answer as the TLS branch for a probe without an upgrade.
	if !isWebSocketUpgrade(r) {
		http.NotFound(w, r)
		return false
	}
	// Same rule as the TLS branch: empty Origin (old clients) or the
	// enrolled host's own origin. Everything else stays forbidden.
	if !c.originAllowed(r, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	// originAllowed already applied the rule; Accept's own Origin-vs-Host
	// check would additionally reject a matching origin when a front
	// rewrites Host.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return false
	}
	// Same frame-sized bound as the plain ws branch: a single ws message
	// carries one protocol frame, never more.
	ws.SetReadLimit(protocol.MaxPayload + 5)
	raw := newWSConn(ctx, ws, conn)
	client := hostOf(conn.RemoteAddr().String())
	// Bound the Noise handshake itself — the mux window was cleared above
	// and ServeConn's deadline only arms after the stream exists.
	window := time.Duration(c.cfg.HandshakeSec) * time.Second
	if window <= 0 {
		window = 5 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(window))
	static, err := c.serverNoise()
	if err != nil {
		_ = raw.Close()
		return true
	}
	ns, peer, _, err := noiseconn.ServerStream(raw, static)
	if err != nil {
		log.Printf("authentication failed from %s: wsn handshake: %v", client, err)
		c.authFail(client)
		_ = raw.Close()
		return true
	}
	_ = conn.SetDeadline(time.Time{})
	// Challenge (passphrase) happens inside ServeConn; identity is the
	// handshake-extracted static, never anything the proxy said.
	meta := ConnMeta{
		NeedsChallenge: true,
		HasNoisePeer:   true,
		NoisePeer:      peer,
		ClientIP:       client,
	}
	_ = c.ServeConn(ctx, ns, meta)
	return true
}
