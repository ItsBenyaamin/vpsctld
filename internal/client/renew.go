package client

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// RenewCert refreshes the client certificate over an authenticated session
// (spec §5.1.1/H5): same device key → same SPKI, and the server re-signs
// with the SAME serial so the allowlist entry never changes. Returns the
// new certificate (PEM).
func RenewCert(ctx context.Context, p vault.Profile, verifier []byte) ([]byte, error) {
	rw, err := Dial(ctx, p)
	if err != nil {
		return nil, err
	}
	defer rw.Close()
	// Bound the whole short exchange — challenge through cert response.
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	w := protocol.NewFrameWriter(rw)
	if err := doChallenge(rw, w, verifier); err != nil {
		return nil, err
	}
	op, err := freshOpID()
	if err != nil {
		return nil, err
	}
	csrPEM, err := renewCSR(p.DeviceKey, p.Name)
	if err != nil {
		return nil, err
	}
	if err := w.JSON(protocol.TypeHello, protocol.Hello{
		Session: "renew", OpID: op, Ts: time.Now().Unix(), CSR: csrPEM,
	}); err != nil {
		return nil, err
	}
	var certPEM []byte
	for {
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			return nil, errors.New("cannot renew — connection lost")
		}
		switch typ {
		case protocol.TypeStdout:
			certPEM = append(certPEM, payload...)
		case protocol.TypeExit:
			if len(certPEM) == 0 {
				return nil, errors.New("cannot renew — server returned no certificate")
			}
			if err := verifyRenewedCert(certPEM, p.DeviceKey, p.AuthorizedSerial); err != nil {
				return nil, err
			}
			return certPEM, nil
		case protocol.TypeError:
			return nil, mapWireError(payload)
		}
	}
}

// verifyRenewedCert rejects a renewal response that does not preserve the
// device key and allowlisted serial (H5). TLS to the server is already
// authenticated, so this catches a buggy or compromised responder before the
// profile stores a certificate that can never authenticate.
func verifyRenewedCert(certPEM, keyPEM []byte, serialHex string) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("renewal returned an invalid certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("renewal returned an invalid certificate: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return errors.New("stored device key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("stored device key: %w", err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return errors.New("stored device key is not ed25519")
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !priv.Public().(ed25519.PublicKey).Equal(pub) {
		return errors.New("renewal returned a certificate for a different key")
	}
	got, err := certSerialHex(certPEM)
	if err != nil {
		return err
	}
	if strings.TrimSpace(serialHex) == "" || !strings.EqualFold(got, serialHex) {
		return errors.New("renewal returned a certificate with a different serial")
	}
	return nil
}

// Run executes cmd with auto-failover and pre-Ack retries (spec §6.3).
// pinned pins a single protocol ("" = failover on); notice receives
// human-readable failover notices (render with NoticeMessage).
func Run(ctx context.Context, o RunOptions) (int, error) {
	return retryRun(ctx, o)
}
