package client

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"vpscontroller/internal/client/browsertls"
)

// chromeUA is a current desktop Chrome user agent. coder/websocket sends no
// User-Agent at all, so without this net/http identifies the client as
// Go-http-client/1.1 (design 2026-11-07 §2).
const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

// wsClientOptions is one WebSocket carriages' TLS identity plus whether the
// request carries the Noise marker (which is also the only branch allowed a
// browser-style Origin header).
type wsClientOptions struct {
	Identity string // certificate identity (leg.ServerName)
	VerifyCA []byte
	Cert     *tls.Certificate
	// TrustSystem widens TLS to system roots + pin. Noise (wsn) dials on
	// a reverse-proxied domain leg only (S1); plain ws must pass false.
	TrustSystem bool
	Noise       bool
}

// newWSHTTPClient builds the HTTP client used by a WebSocket dial. Named
// identities get the browser-shaped hello (unless the policy says native);
// IP literals and --tls-profile native keep the standard library.
func newWSHTTPClient(o wsClientOptions) (*http.Client, error) {
	tlsCfg, err := clientTLSConfig(o.Identity, o.VerifyCA, o.Cert, o.TrustSystem)
	if err != nil {
		return nil, err
	}
	pol := CurrentPolicy()
	if pol.TLS == TLSProfileNative || net.ParseIP(o.Identity) != nil {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}, nil
	}
	tr := &http.Transport{
		ForceAttemptHTTP2: false,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mode := browserECHMode(pol.ECH)
			debugf("ws tls dial %s identity=%s ech=%v", addr, o.Identity, mode)
			start := time.Now()
			echCfg, err := browsertls.ECHConfigFor(ctx, o.Identity, mode)
			if err != nil {
				debugf("ws tls ech config for %s: %v", o.Identity, err)
				return nil, err
			}
			c, err := browsertls.Dial(ctx, network, addr, browsertls.Config{
				ServerName:  o.Identity,
				RootCAs:     tlsCfg.RootCAs,
				Certificate: o.Cert,
				ECHConfig:   echCfg,
				ECHMode:     mode,
			})
			debugf("ws tls dial %s done in %s: %v", addr, time.Since(start).Round(time.Millisecond), err)
			return c, err
		},
	}
	return &http.Client{Transport: tr}, nil
}

// browserECHMode maps the client policy enum onto browsertls' own (the
// package deliberately does not import internal/client).
func browserECHMode(m ECHMode) browsertls.ECHMode {
	switch m {
	case ECHOn:
		return browsertls.ECHOn
	case ECHOff:
		return browsertls.ECHOff
	default:
		return browsertls.ECHAuto
	}
}

// wsRequestHeaders is the browser-shaped upgrade header set. The plain ws
// branch keeps its empty-Origin rule (browsers deliberately cannot complete
// it); only the Noise branch advertises an Origin, and only for a DNS
// identity (an https://<ip> Origin would be foreign to the server).
func wsRequestHeaders(o wsClientOptions) http.Header {
	h := http.Header{}
	h.Set("User-Agent", chromeUA)
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Cache-Control", "no-cache")
	h.Set("Pragma", "no-cache")
	h.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	h.Set("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits")
	if o.Noise && net.ParseIP(o.Identity) == nil {
		h.Set("Origin", "https://"+o.Identity)
	}
	return h
}

// wsHost is the Host header value: the certificate identity, never the
// resolved IPv4 address that may appear in the dial URL.
func wsHost(o wsClientOptions) string { return o.Identity }
