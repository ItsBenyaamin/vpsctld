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
// Returns the signed device certificate (PEM) on success.
func Enroll(ctx context.Context, e *pki.EnrollFile, connect string, verifier []byte, deviceName string, csrPEM, noisePub []byte) ([]byte, error) {
	// Callers pass context.Background() (setup, TUI): without this bound a
	// blackholed address or a server that accepts TCP and stalls leaves the
	// client waiting forever after the device-name prompt.
	ctx, cancel := context.WithTimeout(ctx, enrollTimeout)
	defer cancel()
	rw, err := DialEnroll(ctx, e, connect)
	if err != nil {
		return nil, enrollDialErr(e, err)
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
		NoisePub:   noisePub,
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

// enrollDialErr turns a timed-out enrollment dial into a message that names
// the address, instead of a bare i/o timeout that reads like a hang.
func enrollDialErr(e *pki.EnrollFile, err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("cannot reach server at %s:%d — check the address and that vpsctld is running (timed out after %s)",
			firstNonEmpty(e.Host, e.IP), e.Port, enrollTimeout)
	}
	return err
}
