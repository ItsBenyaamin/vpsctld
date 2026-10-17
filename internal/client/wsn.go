package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/coder/websocket"
	"github.com/flynn/noise"

	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/vault"
)

// DialWSN opens the cleartext Noise-WebSocket transport (wsn design §1):
// ws:// on the app port (port 80 fallback for domains), then a
// Noise IK stream inside the frames. Identity is the handshake static —
// there is no TLS and no certificate on this path.
func DialWSN(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
	static, err := clientNoiseStatic(p.NoiseClientPriv)
	if err != nil {
		return nil, err
	}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)
	return dialAddrs(ctx, p, "", func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		isDomain := addr == p.Host && p.Host != "" && p.Host != p.IP
		return dialWSNClear(ctx, addr, cleartextPorts(p.Port, isDomain), static, serverPub)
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
	return dialAddrs(ctx, p, "", func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		isDomain := addr == e.Host && e.Host != "" && e.Host != e.IP
		return dialWSNClear(ctx, addr, cleartextPorts(e.Port, isDomain), static, serverPub)
	})
}

// cleartextPorts returns the ports to try for one dial address: for a
// domain, port 80 first — an HTTP(S) front owns it (redirect or direct
// upgrade) while the raw app port behind a CF-style front accepts only
// TLS and blackholes cleartext — then the app port as fallback. A bare
// IP has no front: the app port only.
func cleartextPorts(appPort int, isDomain bool) []int {
	if isDomain && appPort != 80 {
		return []int{80, appPort}
	}
	return []int{appPort}
}

func dialWSNClear(ctx context.Context, addr string, ports []int, static *noise.DHKey, serverPub [32]byte) (io.ReadWriteCloser, error) {
	var last error
	for _, port := range ports {
		c, err := dialWSNOnce(ctx, addr, port, static, serverPub)
		if err == nil {
			return c, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

func dialWSNOnce(ctx context.Context, addr string, port int, static *noise.DHKey, serverPub [32]byte) (io.ReadWriteCloser, error) {
	target := net.JoinHostPort(addr, strconv.Itoa(port))
	// Bounded dial; NetConn keeps the CALLER's ctx (lifetime rides on it).
	dctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	wc, _, err := websocket.Dial(dctx, "ws://"+target+"/ws", nil)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("wsn dial %s: %w", target, err)
	}
	raw := websocket.NetConn(ctx, wc, websocket.MessageBinary)
	// Bound the IK handshake (the server arms its own window too).
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	stream, _, err := noiseconn.ClientStream(raw, static, serverPub)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("wsn handshake %s: %w", target, err)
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
