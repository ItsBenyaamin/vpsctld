package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/coder/websocket"
	"github.com/flynn/noise"

	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/vault"
)

// DialWSN opens the Noise-WebSocket transport (wsn design §1): a WebSocket
// carriage with a Noise IK stream inside the frames. Identity is the
// handshake static — TLS, when present, is only a wrapper the front sees.
func DialWSN(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
	static, err := clientNoiseStatic(p.NoiseClientPriv)
	if err != nil {
		return nil, err
	}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)
	return dialAddrs(ctx, p, "", func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		lg := legFor(p, addr)
		return dialWSNClear(ctx, lg.Addr, wsnAttempts(p.Port, lg.Proxied), wsnDialOptions{
			path:        p.WSPathOrDefault(),
			identity:    lg.ServerName,
			verifyCA:    p.ServerVerifyCA,
			trustSystem: lg.TrustSystem,
			static:      static,
			serverPub:   serverPub,
		})
	})
}

// DialWSNEnroll is the enrollment-time wsn dial (wsn design §3): same path,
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
	return dialAddrs(ctx, p, "", func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		lg := legFor(p, addr)
		// The enroll file's cert identity is the enrolled host when it has
		// one — same override as the TLS enroll path in dial.go.
		lg.ServerName = identity
		return dialWSNClear(ctx, lg.Addr, wsnAttempts(e.Port, lg.Proxied), wsnDialOptions{
			path:        e.EffectiveWSPath(),
			identity:    lg.ServerName,
			verifyCA:    e.ServerVerifyCA,
			trustSystem: lg.TrustSystem,
			static:      static,
			serverPub:   serverPub,
		})
	})
}

// wsnAttempt is one (scheme, port) carriage for the Noise stream.
type wsnAttempt struct {
	scheme string
	port   int
}

// wsnAttempts returns the carriages to try for one dial address. For a
// domain, port 80 first — an HTTP front owns it — then wss on 443 for a
// front that terminates TLS, then the app port directly. A bare IP has no
// front: the app port only.
func wsnAttempts(appPort int, isDomain bool) []wsnAttempt {
	if !isDomain {
		return []wsnAttempt{{scheme: "ws", port: appPort}}
	}
	out := make([]wsnAttempt, 0, 3)
	if appPort != 80 {
		out = append(out, wsnAttempt{scheme: "ws", port: 80})
	}
	// Always try the TLS front, even when the app itself is on 443: the
	// direct daemon also speaks TLS, so this one attempt covers both.
	out = append(out, wsnAttempt{scheme: "wss", port: 443})
	if appPort != 443 {
		out = append(out, wsnAttempt{scheme: "ws", port: appPort})
	}
	return out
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
	return &wsnStream{Stream: stream, raw: raw}, nil
}

// wsnStream is the Noise stream plus pass-through deadlines and addresses —
// it IS a net.Conn, so enroll's SetDeadline pin and anything else
// net.Conn-shaped keeps working.
type wsnStream struct {
	*noiseconn.Stream
	raw net.Conn
}

func (w *wsnStream) SetDeadline(t time.Time) error      { return w.raw.SetDeadline(t) }
func (w *wsnStream) SetReadDeadline(t time.Time) error  { return w.raw.SetReadDeadline(t) }
func (w *wsnStream) SetWriteDeadline(t time.Time) error { return w.raw.SetWriteDeadline(t) }
func (w *wsnStream) LocalAddr() net.Addr                { return w.raw.LocalAddr() }
func (w *wsnStream) RemoteAddr() net.Addr               { return w.raw.RemoteAddr() }
