package client

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"

	"github.com/coder/websocket"

	"vpscontroller/internal/client/browsertls"
	"vpscontroller/internal/vault"
)

// DialWS opens the WebSocket branch of the mux (spec §5.5): plain TLS to the
// mux port, then GET /ws — the HTTP request itself classifies the branch, so
// no magic is written. Identity failures wrap ErrServerIdentity, same as
// Dial (spec §7, never retried).
func DialWS(ctx context.Context, p vault.Profile) (net.Conn, error) {
	if err := ValidateProfileDial(p); err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
	if err != nil {
		return nil, fmt.Errorf("device keypair: %w", err)
	}
	lg := dialHostLeg(p)
	opts := wsClientOptions{
		Identity: lg.ServerName,
		VerifyCA: p.ServerVerifyCA,
		Cert:     &cert,
		// Pinned CA only (S1): plain ws carries the session over TLS, so
		// widening to system roots on the proxied domain leg would let a
		// public-cert holder impersonate the server. The authenticated
		// escape through a terminating front is wsn, not ws.
		TrustSystem: false,
	}
	hc, err := newWSHTTPClient(opts)
	if err != nil {
		return nil, err
	}
	u := "wss://" + net.JoinHostPort(v4Addr(lg.Addr), strconv.Itoa(lg.Port)) + p.WSPathOrDefault()
	// Bounded dial; NetConn must keep the CALLER's ctx (connection lifetime
	// rides on it — canceling a dial-scoped ctx would kill a live conn).
	dctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	wc, _, err := websocket.Dial(dctx, u, &websocket.DialOptions{
		HTTPClient: hc,
		// The URL host is the resolved IPv4 address; the Host header must
		// stay the certificate identity (a browser never sends an IP here).
		Host:       wsHost(opts),
		HTTPHeader: wsRequestHeaders(opts),
	})
	cancel()
	if err != nil {
		if browsertls.IsIdentityError(err) {
			return nil, wrapDialIdentity(p, err)
		}
		return nil, err
	}
	return newKeepaliveConn(ctx, websocket.NetConn(ctx, wc, websocket.MessageBinary), wc), nil
}
