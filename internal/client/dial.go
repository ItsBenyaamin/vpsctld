// Package client implements the vpsctl transport clients: TLS dial with the
// raw-branch magic, challenge response, enrollment, run and shell.
package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"

	"vpscontroller/internal/vault"
)

// branchMagic classifies the raw TCP branch immediately after the TLS
// handshake (spec §5.5, M5): the client writes it before anything else.
var branchMagic = []byte("VPSCT\x01")

// ErrServerIdentity is the never-retry class (spec §7): wrong host or not
// our CA. It is never retried and never fails over.
//
//nolint:staticcheck // ST1005: spec §7 fixes this stable message verbatim, period included.
var ErrServerIdentity = errors.New("server identity check FAILED — wrong host or not our CA. Not retrying.")

// Dial opens a mTLS connection to the profile's host:port and writes the
// branch magic. Identity failures wrap ErrServerIdentity.
func Dial(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
	cert, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
	if err != nil {
		return nil, fmt.Errorf("device keypair: %w", err)
	}
	return dialTLS(ctx, p.Host, p.Port, p.ServerVerifyCA, &cert)
}

// DialEnroll opens the bootstrap path: same TLS, but WITHOUT a client
// certificate (the device has none yet — spec §5.3). Authorization happens
// later at the application layer (passphrase challenge + enroll Hello).
func DialEnroll(ctx context.Context, host string, port int, verifyCA []byte) (io.ReadWriteCloser, error) {
	return dialTLS(ctx, host, port, verifyCA, nil)
}

func dialTLS(ctx context.Context, host string, port int, verifyCA []byte, cert *tls.Certificate) (io.ReadWriteCloser, error) {
	cfg, err := clientTLSConfig(host, verifyCA, cert)
	if err != nil {
		return nil, err
	}
	d := &tls.Dialer{Config: cfg}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		if isIdentityError(err) {
			return nil, fmt.Errorf("%w: %v", ErrServerIdentity, err)
		}
		return nil, err
	}
	// The very first bytes after the handshake classify our branch.
	if _, err := c.(*tls.Conn).Write(branchMagic); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func clientTLSConfig(host string, verifyCA []byte, cert *tls.Certificate) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if len(verifyCA) > 0 && !pool.AppendCertsFromPEM(verifyCA) {
		return nil, errors.New("invalid server verify CA")
	}
	cfg := &tls.Config{
		RootCAs:    pool,
		ServerName: host,
		MinVersion: tls.VersionTLS13,
	}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return cfg, nil
}

// isIdentityError reports whether the TLS failure is an identity mismatch
// (wrong host / foreign CA) rather than a transport problem — the two are
// never interchangeable (spec §7).
func isIdentityError(err error) bool {
	var (
		ua x509.UnknownAuthorityError
		he x509.HostnameError
		ce x509.CertificateInvalidError
	)
	return errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ce)
}
