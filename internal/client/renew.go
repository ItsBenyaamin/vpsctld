package client

import (
	"context"
	"errors"
	"io"
	"net"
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
			if len(certPEM) > 0 {
				return certPEM, nil
			}
			return nil, errors.New("cannot renew — server returned no certificate")
		case protocol.TypeError:
			return nil, mapWireError(payload)
		}
	}
}

// Run executes cmd with auto-failover and pre-Ack retries (spec §6.3).
// pinned pins a single protocol ("" = failover on); notice receives
// human-readable failover notices (render with NoticeMessage).
func Run(ctx context.Context, p vault.Profile, verifier []byte, cmd string, stdout io.Writer, pinned string, notice func(proto string, cause error, next string)) (int, error) {
	return retryRun(ctx, p, verifier, cmd, stdout, pinned, notice, nil)
}
