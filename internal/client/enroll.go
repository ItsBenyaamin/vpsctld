package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/netresolve"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
)

// Diagnostics go through netresolve.Debugf (VPSCTL_DEBUG-gated): the
// stable messages must stay verbatim, so the raw cause (EOF vs reset vs
// wire error) is only visible there.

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

// maxCertBytes caps the accumulated certificate PEM in the enroll/renew
// exchanges (F3+N6). A legitimate server sends one ~1–2 KiB PEM in a
// single Stdout frame; 64 KiB is generous headroom that still stops a
// peer streaming Stdout frames forever from growing this buffer without
// bound before any Exit verdict arrives.
const maxCertBytes = 64 << 10

// Enroll performs the bootstrap enrollment (spec §5.3): TLS WITHOUT a client
// cert, passphrase challenge, enroll Hello with a fresh CSR + Noise static.
// Returns the signed device certificate (PEM) on success. noisePriv is the
// fresh X25519 private key setup generated (its public half rides the
// Hello); when the TLS attempt fails — a terminating proxy on the domain,
// or in-path mangling of the direct leg — the enrollment retries over
// cleartext wsn (wsn design §3) before giving up.
type EnrollOptions struct {
	Enroll     *pki.EnrollFile
	Connect    string
	Verifier   []byte
	DeviceName string
	CSR        []byte
	NoisePriv  []byte
}

func Enroll(ctx context.Context, o EnrollOptions) ([]byte, error) {
	// Callers pass context.Background() (setup, TUI): without this bound a
	// blackholed address or a server that accepts TCP and stalls leaves the
	// client waiting forever after the device-name prompt.
	//
	// M9: each leg gets its OWN timeout context (<= enrollTimeout). The old
	// single outer timeout let a stalled TLS leg consume the whole budget,
	// leaving the wsn fallback a dead context that failed instantly — its
	// error then chained over the real TLS cause.
	tlsCtx, tlsCancel := context.WithTimeout(ctx, enrollTimeout)
	cert, err := enrollVia(tlsCtx, o, func(ctx context.Context) (io.ReadWriteCloser, error) {
		return DialEnroll(ctx, o.Enroll, o.Connect)
	})
	tlsCancel()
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
	netresolve.Debugf("tls enroll failed (%v) — retrying over wsn", tlsErr)
	wsnCtx, wsnCancel := context.WithTimeout(ctx, enrollTimeout)
	defer wsnCancel()
	cert, werr := enrollVia(wsnCtx, o, func(ctx context.Context) (io.ReadWriteCloser, error) {
		return DialWSNEnroll(ctx, o.Enroll, o.NoisePriv)
	})
	if werr == nil {
		return cert, nil
	}
	// Chain both causes — the TLS error names the real problem (stale
	// enroll file vs. proxy vs. mangling), the wsn error what was tried
	// next. An identity-only failure still matches ErrServerIdentity
	// (exit 3) through the chain.
	return nil, fmt.Errorf("%w (wsn fallback failed: %w)", tlsErr, werr)
}

// enrollVia is one enrollment attempt over the transport dial returns.
func enrollVia(ctx context.Context, o EnrollOptions, dial func(context.Context) (io.ReadWriteCloser, error)) ([]byte, error) {
	rw, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer rw.Close()
	if c, ok := rw.(net.Conn); ok {
		netresolve.Debugf("dial ok conn=%T remote=%v", rw, c.RemoteAddr())
	}
	// The dial above honors ctx; the frame exchange below does not, so pin
	// the same deadline onto the connection itself.
	if c, ok := rw.(net.Conn); ok {
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
	}
	// M9: a transport that is not a net.Conn cannot take that pin, so bound
	// the exchange through ctx alone: closing rw on ctx.Done unblocks the
	// frame read/write below (every transport's Close does). The watcher
	// exits when the exchange returns (stopWatch) — or with the close.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = rw.Close()
		case <-stopWatch:
		}
	}()
	w := protocol.NewFrameWriter(rw)
	nonce, err := doChallengeNonce(rw, w, o.Verifier)
	if err != nil {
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
		CSR:        o.CSR,
		NoisePub:   noisePubOf(o.NoisePriv),
		DeviceName: o.DeviceName,
	}
	hello.Proof = auth.EnrollProof(o.Verifier, nonce, &hello)
	if err := w.JSON(protocol.TypeHello, hello); err != nil {
		return nil, err
	}
	netresolve.Debugf("hello written (op=%s dev=%q csr=%dB)", op, o.DeviceName, len(o.CSR))
	var certPEM []byte
	for {
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			netresolve.Debugf("frame read failed: %v (deadline_ctx=%v conn_state follows)", err, ctx.Err())
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return nil, errors.New("enrollment timed out — the server accepted the connection but never finished it")
			}
			return nil, errors.New("cannot enroll — wrong passphrase, expired, or server refused")
		}
		netresolve.Debugf("frame type=%#x len=%d payload=%.120q", byte(typ), len(payload), payload)
		switch typ {
		case protocol.TypeStdout:
			certPEM = append(certPEM, payload...)
			if len(certPEM) > maxCertBytes {
				return nil, &wireVerdict{errors.New("cannot enroll — server returned too much data")}
			}
		case protocol.TypeExit:
			// Mirror transfer.go's awaitFileAck: only Exit{0} is success.
			// Any certificate bytes preceding a failing exit are not a
			// usable credential and must not be returned as one.
			var e protocol.ExitMsg
			if err := json.Unmarshal(payload, &e); err != nil || e.Code != 0 {
				return nil, &wireVerdict{errors.New("cannot enroll — wrong passphrase, expired, or server refused")}
			}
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
