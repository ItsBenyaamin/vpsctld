package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
)

// debugf reports enroll-path diagnostics on stderr when VPSCTL_DEBUG is set:
// the stable spec §7 messages must stay verbatim, so the raw cause (EOF vs
// reset vs wire error) is only visible here.
func debugf(format string, args ...any) {
	if os.Getenv("VPSCTL_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "[vpsctl] "+format+"\n", args...)
	}
}

// wireVerdict marks an error the server explicitly rendered (TypeError
// frame, exit-without-cert): a final answer, never retried on another
// leg. Unwrap keeps errors.Is matching the mapped sentinels intact.
type wireVerdict struct{ error }

func (w *wireVerdict) Unwrap() error { return w.error }

func isWireVerdict(err error) bool {
	var w *wireVerdict
	return errors.As(err, &w)
}

// enrollTimeout bounds one whole enrollment attempt (dial + handshake +
// challenge + cert). A var so tests can shrink it.
var enrollTimeout = 15 * time.Second

// Enroll performs the bootstrap enrollment (spec §5.3): TLS WITHOUT a client
// cert, passphrase challenge, enroll Hello with a fresh CSR + Noise static.
// Returns the signed device certificate (PEM) on success. noisePriv is the
// fresh X25519 private key setup generated (its public half rides the
// Hello); when the TLS attempt fails — a terminating proxy on the domain,
// or in-path mangling of the direct leg — the enrollment retries over
// cleartext wsn (wsn design §3) before giving up.
func Enroll(ctx context.Context, e *pki.EnrollFile, connect string, verifier []byte, deviceName string, csrPEM, noisePriv []byte) ([]byte, error) {
	// Callers pass context.Background() (setup, TUI): without this bound a
	// blackholed address or a server that accepts TCP and stalls leaves the
	// client waiting forever after the device-name prompt.
	ctx, cancel := context.WithTimeout(ctx, enrollTimeout)
	defer cancel()

	cert, err := enrollVia(ctx, e, connect, verifier, deviceName, csrPEM, noisePriv, false)
	if err == nil {
		return cert, nil
	}
	// A server-sent verdict (wire error, exit-without-cert) is final: only
	// transport-class failures (identity mismatch, EOF/reset/MAC, silent
	// deadline close) retry over cleartext wsn (wsn design §3).
	if isWireVerdict(err) {
		return nil, err
	}
	// Plain ErrServerIdentity (terminal at the IP / single shared address)
	// is the locked posture: an ip-pinned dial never continues past an
	// identity failure — not even to wsn. Only the Domain flavour (proxy
	// in front, per-address walk exhausted) and non-identity transport
	// failures retry.
	if errors.Is(err, ErrServerIdentity) && !errors.Is(err, ErrServerIdentityDomain) {
		return nil, err
	}
	tlsErr := err
	debugf("tls enroll failed (%v) — retrying over wsn", tlsErr)
	cert, werr := enrollVia(ctx, e, connect, verifier, deviceName, csrPEM, noisePriv, true)
	if werr == nil {
		return cert, nil
	}
	// Chain both causes — the TLS error names the real problem (stale
	// enroll file vs. proxy vs. mangling), the wsn error what was tried
	// next. An identity-only failure still matches ErrServerIdentity
	// (exit 3) through the chain.
	return nil, fmt.Errorf("%w (wsn fallback failed: %v)", tlsErr, werr)
}

// enrollVia is one enrollment attempt over TLS (viaWSN=false) or cleartext
// wsn (viaWSN=true).
func enrollVia(ctx context.Context, e *pki.EnrollFile, connect string, verifier []byte, deviceName string, csrPEM, noisePriv []byte, viaWSN bool) ([]byte, error) {
	var (
		rw  io.ReadWriteCloser
		err error
	)
	if viaWSN {
		rw, err = DialWSNEnroll(ctx, e, noisePriv)
	} else {
		rw, err = DialEnroll(ctx, e, connect)
	}
	if err != nil {
		return nil, err
	}
	defer rw.Close()
	if c, ok := rw.(net.Conn); ok {
		debugf("dial ok (wsn=%v) conn=%T remote=%v", viaWSN, rw, c.RemoteAddr())
	}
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
	debugf("hello written (op=%s dev=%q csr=%dB)", op, deviceName, len(csrPEM))
	var certPEM []byte
	for {
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			debugf("frame read failed: %v (deadline_ctx=%v conn_state follows)", err, ctx.Err())
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return nil, errors.New("enrollment timed out — the server accepted the connection but never finished it")
			}
			return nil, errors.New("cannot enroll — wrong passphrase, expired, or server refused")
		}
		debugf("frame type=%#x len=%d payload=%.120q", byte(typ), len(payload), payload)
		switch typ {
		case protocol.TypeStdout:
			certPEM = append(certPEM, payload...)
		case protocol.TypeExit:
			if len(certPEM) > 0 {
				return certPEM, nil
			}
			return nil, &wireVerdict{errors.New("cannot enroll — wrong passphrase, expired, or server refused")}
		case protocol.TypeError:
			return nil, &wireVerdict{mapWireError(payload)}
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
