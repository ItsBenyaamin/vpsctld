package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/flynn/noise"

	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/vault"
)

// DialWSN opens the Noise-WebSocket transport: a WebSocket
// carriage with a Noise IK stream inside the frames. Identity is the
// handshake static — TLS, when present, is only a wrapper the front sees.
// This is the one dial allowed to widen TLS to system roots on the
// proxied-domain leg (leg.TrustSystem, S1): a TLS-terminating front
// (Cloudflare) presents a publicly-trusted cert, and accepting it grants
// the front nothing — Noise IK with the pinned server static still
// authenticates the origin end-to-end. TLS-carried transports pin only.
func DialWSN(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
	static, err := clientNoiseStatic(p.NoiseClientPriv)
	if err != nil {
		return nil, err
	}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)
	allow := CurrentPolicy().AllowCleartext
	conn, err := dialAddrs(ctx, p, "", func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		lg := legFor(p, addr)
		return dialWSNClear(ctx, lg.Addr, wsnAttempts(p.Port, p.ReverseProxy && lg.Proxied, isDomainDial(p, addr), allow), wsnDialOptions{
			path:        p.WSPathOrDefault(),
			identity:    lg.ServerName,
			verifyCA:    p.ServerVerifyCA,
			trustSystem: lg.TrustSystem,
			static:      static,
			serverPub:   serverPub,
		})
	})
	if err != nil && !allow && profileCleartextPossible(p, p.Port) {
		return nil, addCleartextHint(err)
	}
	return conn, err
}

// addCleartextHint explains a ladder failure that could have had a ws://
// carriage. It wraps (never replaces) the collapsed causes.
func addCleartextHint(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w\n%s", err, cleartextDisabledHint)
}

// DialWSNEnroll is the enrollment-time wsn dial: same path,
// but the client static is the fresh keypair setup just generated — the
// device has no certificate yet, and the Noise static + passphrase gate
// enrollment instead.
func DialWSNEnroll(ctx context.Context, e *pki.EnrollFile, noisePriv []byte) (io.ReadWriteCloser, error) {
	static, err := clientNoiseStatic(noisePriv)
	if err != nil {
		return nil, err
	}
	var serverPub [32]byte
	copy(serverPub[:], e.ServerNoisePub)
	p := vault.Profile{Host: e.Host, IP: e.IP, ReverseProxy: e.ReverseProxy}
	identity := e.Host
	if identity == "" {
		identity = e.IP
	}
	allow := CurrentPolicy().AllowCleartext
	conn, err := dialAddrs(ctx, p, "", func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		lg := legFor(p, addr)
		// The enroll file's cert identity is the enrolled host when it has
		// one — same override as the TLS enroll path in dial.go.
		lg.ServerName = identity
		return dialWSNClear(ctx, lg.Addr, wsnAttempts(e.Port, p.ReverseProxy && lg.Proxied, isDomainDial(p, addr), allow), wsnDialOptions{
			path:        e.EffectiveWSPath(),
			identity:    lg.ServerName,
			verifyCA:    e.ServerVerifyCA,
			trustSystem: lg.TrustSystem,
			static:      static,
			serverPub:   serverPub,
		})
	})
	if err != nil && !allow && profileCleartextPossible(p, e.Port) {
		return nil, addCleartextHint(err)
	}
	return conn, err
}

// wsnAttempt is one (scheme, port) carriage for the Noise stream.
type wsnAttempt struct {
	scheme string
	port   int
}

// cleartextDisabledHint is appended to a failed wsn ladder when the policy
// suppressed ws:// attempts: the failure message must say how to restore them
// (cleartext carriages are off by default, an intentional behavior change).
const cleartextDisabledHint = "cleartext WebSocket attempts are disabled by default; pass --allow-cleartext or put a TLS front in front of the daemon"

// wsnAttempts returns the carriages to try for one dial address. The TLS
// front on 443 always comes first for domains; a bare IP dials its app port
// with TLS. Cleartext ws:// carriages are appended only when the policy
// allows them, and never first (a cleartext carriage must not pre-empt TLS).
func wsnAttempts(appPort int, proxied, directDomain, allowCleartext bool) []wsnAttempt {
	var out []wsnAttempt
	seen := make(map[wsnAttempt]bool, 4)
	add := func(scheme string, port int) {
		if port <= 0 {
			return
		}
		a := wsnAttempt{scheme: scheme, port: port}
		if seen[a] {
			return
		}
		seen[a] = true
		out = append(out, a)
	}
	switch {
	case proxied:
		// An HTTP front owns 443; the app is not reachable directly.
		add("wss", 443)
	case directDomain:
		// A front may still exist on 443; the daemon's own TLS listener is
		// the private equivalent of the old cleartext app-port attempt.
		add("wss", 443)
		add("wss", appPort)
	default:
		// A bare IP has no front: the app port only.
		add("wss", appPort)
	}
	if allowCleartext {
		if directDomain || proxied {
			if appPort != 80 {
				add("ws", 80)
			}
		}
		if appPort != 443 {
			add("ws", appPort)
		}
	}
	return out
}

// wsnCleartextPossible reports whether the ladder for this leg would contain
// a ws:// attempt if cleartext were enabled.
func wsnCleartextPossible(appPort int, proxied, directDomain bool) bool {
	if (directDomain || proxied) && appPort != 80 {
		return true
	}
	return appPort != 443
}

// profileCleartextPossible reports whether any dial target for p would have a
// cleartext carriage. Used to decide whether the failure hint is warranted.
func profileCleartextPossible(p vault.Profile, appPort int) bool {
	for _, addr := range dialTargets(p, "") {
		lg := legFor(p, addr)
		if wsnCleartextPossible(appPort, p.ReverseProxy && lg.Proxied, isDomainDial(p, addr)) {
			return true
		}
	}
	return false
}

type wsnDialOptions struct {
	path        string
	identity    string
	verifyCA    []byte
	trustSystem bool
	static      *noise.DHKey
	serverPub   [32]byte
}

func dialWSNClear(ctx context.Context, addr string, attempts []wsnAttempt, o wsnDialOptions) (io.ReadWriteCloser, error) {
	if len(attempts) == 0 {
		return nil, fmt.Errorf("wsn: no carriages configured for %s", addr)
	}
	var tried []cause
	for _, a := range attempts {
		c, err := dialWSNOnce(ctx, addr, a, o)
		if err == nil {
			return c, nil
		}
		// Each attempt error already names its carriage (scheme://host:port),
		// so no label: the joined message reads as one line per carriage.
		tried = append(tried, cause{err: err})
		if ctx.Err() != nil {
			break
		}
	}
	return nil, collapse(tried)
}

func dialWSNOnce(ctx context.Context, addr string, a wsnAttempt, o wsnDialOptions) (io.ReadWriteCloser, error) {
	target := net.JoinHostPort(addr, strconv.Itoa(a.port))
	wo := wsClientOptions{
		Identity:    o.identity,
		VerifyCA:    o.verifyCA,
		TrustSystem: o.trustSystem,
		Noise:       a.scheme == "wss",
	}
	opts := &websocket.DialOptions{
		HTTPHeader: wsRequestHeaders(wo),
	}
	if a.scheme == "wss" {
		// The TLS branch advertises the certificate identity as Host; the
		// cleartext ladder is a last resort and keeps the address-based Host.
		opts.Host = wsHost(wo)
		hc, err := newWSHTTPClient(wo)
		if err != nil {
			return nil, err
		}
		opts.HTTPClient = hc
		// The server's ws branch needs this marker to run the Noise
		// responder; the proxy only sees an ordinary wss upgrade carrying
		// sealed bytes.
		if opts.HTTPHeader == nil {
			opts.HTTPHeader = http.Header{}
		}
		opts.HTTPHeader.Set("Vps-Noise", "1")
	}
	// Bounded dial; NetConn keeps the CALLER's ctx (lifetime rides on it).
	dctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	wc, _, err := websocket.Dial(dctx, a.scheme+"://"+target+o.path, opts)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("wsn dial %s://%s: %w", a.scheme, target, err)
	}
	raw := websocket.NetConn(ctx, wc, websocket.MessageBinary)
	// Bound the IK handshake (the server arms its own window too).
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	stream, _, err := noiseconn.ClientStream(raw, o.static, o.serverPub)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("wsn handshake %s://%s: %w", a.scheme, target, err)
	}
	_ = raw.SetDeadline(time.Time{})
	stop := make(chan struct{})
	startWSKeepalive(ctx, wc, stop)
	return &wsnStream{Stream: stream, raw: raw, stop: stop}, nil
}

// wsnStream is the Noise stream plus pass-through deadlines and addresses —
// it IS a net.Conn, so enroll's SetDeadline pin and anything else
// net.Conn-shaped keeps working.
type wsnStream struct {
	*noiseconn.Stream
	raw  net.Conn
	stop chan struct{}
	once sync.Once
}

// Close stops the WebSocket keepalive before the Noise stream closes the
// underlying carriage.
func (w *wsnStream) Close() error {
	w.once.Do(func() {
		if w.stop != nil {
			close(w.stop)
		}
	})
	return w.Stream.Close()
}

func (w *wsnStream) SetDeadline(t time.Time) error      { return w.raw.SetDeadline(t) }
func (w *wsnStream) SetReadDeadline(t time.Time) error  { return w.raw.SetReadDeadline(t) }
func (w *wsnStream) SetWriteDeadline(t time.Time) error { return w.raw.SetWriteDeadline(t) }
func (w *wsnStream) LocalAddr() net.Addr                { return w.raw.LocalAddr() }
func (w *wsnStream) RemoteAddr() net.Addr               { return w.raw.RemoteAddr() }
