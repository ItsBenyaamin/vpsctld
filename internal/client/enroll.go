package client

import (
	"context"
	"errors"
	"time"

	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
)

// Enroll performs the bootstrap enrollment (spec §5.3): TLS WITHOUT a client
// cert, passphrase challenge, enroll Hello with a fresh CSR + Noise static.
// Returns the signed device certificate (PEM) on success.
func Enroll(ctx context.Context, e *pki.EnrollFile, connect string, verifier []byte, deviceName string, csrPEM, noisePub []byte) ([]byte, error) {
	rw, err := DialEnroll(ctx, e, connect)
	if err != nil {
		return nil, err
	}
	defer rw.Close()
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
