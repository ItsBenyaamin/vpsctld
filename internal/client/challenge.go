package client

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/netresolve"
	"vpscontroller/internal/protocol"
)

// ErrServerBusy is terminal: no failover (spec §6.3) — the session slot is
// server-wide, so another server cannot help.
var ErrServerBusy = errors.New("server busy — another session is active")

// doChallenge performs the challenge/response frame pair on a fresh
// connection: read Challenge(32-byte nonce), answer HMAC(verifier, nonce).
// A rejected response (TypeError) surfaces as the stable auth message.
func doChallenge(rw io.Reader, w *protocol.FrameWriter, verifier []byte) error {
	_, err := doChallengeNonce(rw, w, verifier)
	return err
}

// doChallengeNonce is doChallenge plus the nonce, for callers that must bind
// later material (enrollment) to this exact challenge.
func doChallengeNonce(rw io.Reader, w *protocol.FrameWriter, verifier []byte) ([]byte, error) {
	typ, nonce, err := protocol.ReadFrame(rw)
	if err != nil {
		netresolve.Debugf("challenge read failed: %v", err)
		// no frame at all is transport-class (server dropped us — throttle,
		// restart, censorship), never an auth verdict: it must fail over
		return nil, fmt.Errorf("waiting for server: %w", err)
	}
	netresolve.Debugf("challenge frame type=%#x len=%d", byte(typ), len(nonce))
	if typ == protocol.TypeError {
		netresolve.Debugf("challenge wire error: %.200q", nonce)
		return nil, &wireVerdict{mapWireError(nonce)}
	}
	if typ != protocol.TypeChallenge || len(nonce) != 32 {
		return nil, errors.New("authentication rejected by server")
	}
	resp := auth.Response(verifier, nonce)
	// Length only: the verifier-derived value itself is never logged (audit
	// L-1) — a debug log must not become an oracle for the response bytes.
	if err := w.Write(protocol.TypeResponse, resp); err != nil {
		return nil, err
	}
	netresolve.Debugf("challenge response written (%dB)", 32)
	return nonce, nil
}

// mapWireError converts the server's stable error payload (spec §7) into the
// client's long-form message, or the verbatim server string when unknown.
func mapWireError(payload []byte) error {
	var e protocol.ErrorMsg
	if json.Unmarshal(payload, &e) != nil || e.Msg == "" {
		return errors.New("server error")
	}
	switch e.Msg {
	case "device not authorized":
		return ErrNotAuthorized
	case "authentication failed":
		return ErrAuthRejected
	case "server busy — another session is active":
		return ErrServerBusy
	case "enrollment closed":
		return ErrEnrollmentClosed
	case "shell not allowed":
		return ErrShellHTTP
	case "file too large":
		return ErrFileTooLarge
	case "destination already exists":
		return ErrDestExists
	default:
		return errors.New(e.Msg)
	}
}

// freshOpID returns the idempotency key required in every Hello: 16 random
// bytes, hex-encoded (spec §5.9).
func freshOpID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
