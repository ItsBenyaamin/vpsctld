package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
)

// enrollTimeout bounds one whole enrollment attempt (dial + handshake +
// challenge + cert). A var so tests can shrink it.
var enrollTimeout = 15 * time.Second

// Enroll performs the bootstrap enrollment (spec §5.3): TLS WITHOUT a client
// cert, passphrase challenge, enroll Hello with a fresh CSR + Noise static.
// Returns the signed device certificate (PEM) on success. noisePriv is the
// fresh X25519 private key setup generated (its public half rides the
// Hello); when the domain's TLS identity fails — a terminating proxy — the
// dial falls back to cleartext wsn (wsn design §3).
func Enroll(ctx context.Context, e *pki.EnrollFile, connect string, verifier []byte, deviceName string, csrPEM, noisePriv []byte) ([]byte, error) {
	// Callers pass context.Background() (setup, TUI): without this bound a
	// blackholed address or a server that accepts TCP and stalls leaves the
	// client waiting forever after the device-name prompt.
	ctx, cancel := context.WithTimeout(ctx, enrollTimeout)
	defer cancel()
	rw, err := DialEnroll(ctx, e, connect)
	if err != nil && errors.Is(err, ErrServerIdentityDomain) {
		// The domain sits behind a TLS terminator (wsn design §3): retry
		// enrollment over cleartext wsn before giving up. If wsn fails
		// too, chain both causes — the TLS identity error names the real
		// problem (stale enroll file vs. proxy), the wsn error what was
		// tried next. The chain still matches ErrServerIdentity (exit 3).
		tlsErr := err
		rw, err = DialWSNEnroll(ctx, e, noisePriv)
		if err != nil {
			return nil, fmt.Errorf("%w (wsn fallback failed: %v)", tlsErr, err)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rw.Close()
	// The dial above honors ctx; the frame exchange below does not, so pin
	// the same deadline onto the connection itself.
	if c, ok := rw.(net.Conn); ok {
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
	}
	w := protocol.NewFrameWriter(rw)
	if err := doChallenge(rw, w, verifier); err != nil {
		return nil, err
	}
	op, err := freshOpID()
	if err != nil {
		return nil, err
	}
	hello := protocol.Hello{
		Session:    "enroll",
		OpID:       op,
		Ts:         time.Now().Unix(),
		CSR:        csrPEM,
		NoisePub:   noisePubOf(noisePriv),
		DeviceName: deviceName,
	}
	if err := w.JSON(protocol.TypeHello, hello); err != nil {
		return nil, err
	}
	var certPEM []byte
	for {
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return nil, errors.New("enrollment timed out — the server accepted the connection but never finished it")
			}
			return nil, errors.New("cannot enroll — wrong passphrase, expired, or server refused")
		}
		switch typ {
		case protocol.TypeStdout:
			certPEM = append(certPEM, payload...)
		case protocol.TypeExit:
			if len(certPEM) > 0 {
				return certPEM, nil
			}
			return nil, errors.New("cannot enroll — wrong passphrase, expired, or server refused")
		case protocol.TypeError:
			return nil, mapWireError(payload)
		default:
			// ignore keepalive-class frames
		}
	}
}

// noisePubOf derives the public half from the stored private bytes — the
// Hello carries the public, never the private.
func noisePubOf(priv []byte) []byte {
	k, err := clientNoiseStatic(priv)
	if err != nil {
		return nil // impossible: EnrollProfile just generated it
	}
	return k.Public
}
