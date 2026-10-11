package client

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strconv"

	"github.com/coder/websocket"

	"vpscontroller/internal/vault"
)

// DialWS opens the WebSocket branch of the mux (spec §5.5): plain TLS to the
// mux port, then GET /ws — the HTTP request itself classifies the branch, so
// no magic is written. Identity failures wrap ErrServerIdentity, same as
// Dial (spec §7, never retried).
func DialWS(ctx context.Context, p vault.Profile) (net.Conn, error) {
	cert, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
	if err != nil {
		return nil, fmt.Errorf("device keypair: %w", err)
	}
	cfg, err := clientTLSConfig(p.IdentityHost(), p.ServerVerifyCA, &cert)
	if err != nil {
		return nil, err
	}
	// Custom TLSClientConfig: automatic HTTP/2 stays off, so the mux sees a
	// plain HTTP/1.1 upgrade, never an h2 preface.
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	u := "wss://" + net.JoinHostPort(p.DialHost(), strconv.Itoa(p.Port)) + "/ws"
	wc, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: hc})
	if err != nil {
		if isIdentityError(err) {
			return nil, fmt.Errorf("%w: %v", ErrServerIdentity, err)
		}
		return nil, err
	}
	return websocket.NetConn(ctx, wc, websocket.MessageBinary), nil
}
