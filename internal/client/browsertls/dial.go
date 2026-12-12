package browsertls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"

	"vpscontroller/internal/netresolve"
)

// Config is one browser TLS target. The client resolves the certificate
// identity, roots, and optional device certificate from the profile; this
// package never imports internal/client.
//
// TLSConfig, when set, is the single base configuration (identity, roots,
// device certificate) built by the caller; the browser and native
// handshakes derive from a clone of it. ServerName/RootCAs/Certificate
// remain for direct callers that build the fields themselves.
type Config struct {
	// TLSConfig is the caller's one TLS configuration; cloned before use.
	TLSConfig *tls.Config
	// ServerName is the certificate identity. It is a DNS name when the
	// browser profile applies; IP literals use the native path.
	ServerName string
	// RootCAs is the pinned pool (plus system roots only for Noise-carried
	// wsn dials on a proxied domain; TLS-carried dials pin only).
	RootCAs *x509.CertPool
	// Certificate is the optional device certificate. uTLS uses its own
	// certificate type, so it is converted on the way in.
	Certificate *tls.Certificate
	// ECHConfig is a serialized ECHConfigList, empty when ECH is unavailable.
	ECHConfig []byte

	// ECHMode tells Dial what to do when the server rejects ECH. The
	// client's own enum is mapped to this one by the caller.
	ECHMode ECHMode
}

// ECHMode is the policy enum shared with the client (defined in
// netresolve so neither package imports the other for it).
type ECHMode = netresolve.ECHMode

const (
	ECHAuto = netresolve.ECHAuto
	ECHOn   = netresolve.ECHOn
	ECHOff  = netresolve.ECHOff
)

var sessionCache = utls.NewLRUClientSessionCache(32)

// Dial opens a TCP connection to addr and runs the browser handshake. On a
// non-identity failure it retries once with the standard library; identity
// failures are returned untouched because they mean the certificate is wrong,
// not the fingerprint.
func Dial(ctx context.Context, network, addr string, cfg Config) (net.Conn, error) {
	conn, err := dialBrowser(ctx, network, addr, cfg)
	if err == nil {
		return conn, nil
	}
	if IsIdentityError(err) || isECHRejection(err) {
		return nil, err
	}
	netresolve.Debugf("browser TLS failed at %s (%v); retrying with native TLS", cfg.ServerName, err)
	return dialNative(ctx, network, addr, cfg)
}

func dialBrowser(ctx context.Context, network, addr string, cfg Config) (net.Conn, error) {
	return withECHRetry(cfg, func(ech []byte) (net.Conn, error) {
		return dialBrowserOnce(ctx, network, addr, cfg, ech)
	})
}

// withECHRetry applies the bounded ECH policy: at most two ECH attempts (the
// second using the server's RetryConfigList), then one no-ECH attempt under
// auto. ECHOn fails instead; ECHOff never reaches here with a config.
func withECHRetry(cfg Config, attempt func([]byte) (net.Conn, error)) (net.Conn, error) {
	conn, err := attempt(cfg.ECHConfig)
	if err == nil {
		return conn, nil
	}
	if !isECHRejection(err) || len(cfg.ECHConfig) == 0 {
		return nil, err
	}
	var rejection *utls.ECHRejectionError
	errors.As(err, &rejection)
	if len(rejection.RetryConfigList) > 0 {
		netresolve.Debugf("ech config rejected for %s; retrying with the server's config", cfg.ServerName)
		conn, err = attempt(rejection.RetryConfigList)
		if err == nil {
			return conn, nil
		}
		if !isECHRejection(err) {
			return nil, err
		}
	}
	if cfg.ECHMode == ECHOn {
		return nil, fmt.Errorf("ech required but the server rejected it for %s: %w", cfg.ServerName, err)
	}
	netresolve.Debugf("ech rejected for %s; retrying without ech", cfg.ServerName)
	return attempt(nil)
}

func dialBrowserOnce(ctx context.Context, network, addr string, cfg Config, ech []byte) (net.Conn, error) {
	raw, err := dialFour(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	conn, err := browserHandshakeFn(ctx, raw, cfg, ech)
	if err == nil {
		return conn, nil
	}
	_ = raw.Close()
	return nil, err
}

// browserHandshakeFn is swappable in tests to exercise the native fallback
// without depending on a uTLS failure mode.
var browserHandshakeFn = browserHandshake

// browserHandshake runs uTLS over an already-dialed socket. A fresh spec per
// attempt keeps the preset's per-connection state isolated.
func browserHandshake(ctx context.Context, raw net.Conn, cfg Config, echConfig []byte) (*utls.UConn, error) {
	spec, err := chromeSpec()
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	base := cfg.baseTLSConfig()
	ucfg := &utls.Config{
		ServerName:                     cfg.ServerName,
		RootCAs:                        base.RootCAs,
		MinVersion:                     base.MinVersion,
		NextProtos:                     append([]string(nil), alpnHTTP11...),
		EncryptedClientHelloConfigList: echConfig,
		ClientSessionCache:             sessionCache,
	}
	if ucfg.ServerName == "" {
		ucfg.ServerName = base.ServerName
	}
	if ucfg.MinVersion == 0 {
		ucfg.MinVersion = tls.VersionTLS13
	}
	for _, cert := range base.Certificates {
		ucfg.Certificates = append(ucfg.Certificates, utls.Certificate{
			Certificate: cert.Certificate,
			PrivateKey:  cert.PrivateKey,
			Leaf:        cert.Leaf,
		})
	}
	conn := utls.UClient(raw, ucfg, utls.HelloChrome_Auto)
	if err := conn.ApplyPreset(spec); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("apply chrome spec: %w", err)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		_ = raw.Close()
		return nil, fmt.Errorf("browser TLS negotiated ALPN %q, want http/1.1", got)
	}
	if conn.ConnectionState().ECHAccepted {
		netresolve.Debugf("ech accepted for %s", cfg.ServerName)
	}
	return conn, nil
}

// dialNative is the rollback handshake: the same identity and roots, but the
// standard library's ClientHello.
func dialNative(ctx context.Context, network, addr string, cfg Config) (net.Conn, error) {
	raw, err := dialFour(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tcfg := cfg.baseTLSConfig()
	if tcfg.ServerName == "" {
		tcfg.ServerName = cfg.ServerName
	}
	if tcfg.MinVersion == 0 {
		tcfg.MinVersion = tls.VersionTLS13
	}
	// The native rollback speaks the same ALPN as the browser path.
	tcfg.NextProtos = append([]string(nil), alpnHTTP11...)
	conn := tls.Client(raw, tcfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// dialFour resolves a DNS target to IPv4 before dialing, so a broken v6
// route cannot blackhole the dial. Names go through the process resolver
// (DoH in production), so a blackholed system resolver cannot fail an
// otherwise dialable path; when no IPv4 is found the name is dialed as-is
// and the dialer's own resolver gets its chance.
func dialFour(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	target := net.JoinHostPort(netresolve.FirstIPv4(ctx, host), port)
	if target != addr {
		netresolve.Debugf("dialFour %s -> %s", addr, target)
	}
	c, err := d.DialContext(ctx, network, target)
	netresolve.Debugf("dialFour %s -> %s: %v", addr, target, err)
	return c, err
}

// baseTLSConfig returns the one base TLS configuration for this dial: a
// clone of the caller's TLSConfig when set, otherwise one built from the
// legacy ServerName/RootCAs/Certificate fields.
func (cfg Config) baseTLSConfig() *tls.Config {
	if cfg.TLSConfig != nil {
		return cfg.TLSConfig.Clone()
	}
	tcfg := &tls.Config{
		ServerName: cfg.ServerName,
		RootCAs:    cfg.RootCAs,
		MinVersion: tls.VersionTLS13,
	}
	if cfg.Certificate != nil {
		tcfg.Certificates = []tls.Certificate{*cfg.Certificate}
	}
	return tcfg
}

// IsIdentityError reports certificate problems that must never trigger the
// native fallback: a different ClientHello cannot fix a wrong identity.
func IsIdentityError(err error) bool {
	var (
		ua x509.UnknownAuthorityError
		he x509.HostnameError
		ce x509.CertificateInvalidError
	)
	return errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ce)
}

func isECHRejection(err error) bool {
	var rej *utls.ECHRejectionError
	return errors.As(err, &rej)
}
