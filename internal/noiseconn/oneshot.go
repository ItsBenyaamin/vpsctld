package noiseconn

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"io"

	"github.com/flynn/noise"
)

// One-shot HTTP handshake (plan T13): one POST = one fresh IK handshake.
// msg1 carries no payload; the request payload is sealed beside it under
// HKDF(verifier, transcript) — the transcript (Noise h right after msg1) is
// public on the wire, so the key also mixes in the verifier only both sides
// know. The response frames ride inside msg2's Noise payload (encrypted
// under keys an observer cannot derive).

// oneshotKeyInfo labels the HKDF expansion of (verifier, transcript) into the
// one-shot request-payload key (plan T13).
const oneshotKeyInfo = "vpsctl-http-v1"

// SealKey derives the request-payload key for one one-shot HTTP handshake.
func SealKey(verifier, transcript []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, verifier, transcript, oneshotKeyInfo, 32)
}

// ClientOneShot is one request's IK state: msg1 already written, payload
// sealed beside it, msg2 consumed from the response body.
type ClientOneShot struct {
	hs       *noise.HandshakeState
	verifier []byte
	msg1     []byte
}

// NewClientOneShot starts a fresh handshake (fresh ephemeral per call —
// never resend identical msg1 bytes, spec §5.9).
func NewClientOneShot(clientStatic *noise.DHKey, serverStaticPub [32]byte, verifier []byte) (*ClientOneShot, error) {
	hs, err := noise.NewHandshakeState(newConfig(true, *clientStatic, serverStaticPub[:]))
	if err != nil {
		return nil, err
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil) // IK msg1, no payload
	if err != nil {
		return nil, errHandshake(err)
	}
	return &ClientOneShot{hs: hs, verifier: verifier, msg1: msg1}, nil
}

// Transcript is the channel binding pinned right after msg1 — what the
// request HMAC covers (both sides derive it the same way, so the value
// cannot cover itself, spec §5.6).
func (c *ClientOneShot) Transcript() []byte {
	return c.hs.ChannelBinding()
}

// Body builds the request body: framed msg1 ‖ sealed payload.
func (c *ClientOneShot) Body(payload []byte) ([]byte, error) {
	key, err := SealKey(c.verifier, c.hs.ChannelBinding())
	if err != nil {
		return nil, err
	}
	pa, err := NewPacketAEAD(key)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := writeHandshakeFrame(&b, c.msg1); err != nil {
		return nil, err
	}
	b.Write(pa.Seal(0, payload))
	return b.Bytes(), nil
}

// Finish consumes the response body (framed msg2) and returns the response
// frames decrypted from msg2's payload. A wrong pinned server key or a
// tampered response fails here.
func (c *ClientOneShot) Finish(respBody []byte) ([]byte, error) {
	msg2, err := readHandshakeFrame(bytes.NewReader(respBody))
	if err != nil {
		return nil, err
	}
	payload, cs1, cs2, err := c.hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, errHandshake(err)
	}
	if cs1 == nil || cs2 == nil {
		return nil, errHandshake(errors.New("handshake incomplete"))
	}
	return payload, nil
}

// ServerOneShot is one request's responder state.
type ServerOneShot struct {
	hs       *noise.HandshakeState
	verifier []byte
}

// NewServerOneShot completes the responder half of msg1 and returns the
// client's static (extracted from msg1 — the allowlist identity, M3).
func NewServerOneShot(msg1 []byte, serverStatic *noise.DHKey, verifier []byte) (*ServerOneShot, [32]byte, error) {
	var zero [32]byte
	hs, err := noise.NewHandshakeState(newConfig(false, *serverStatic, nil))
	if err != nil {
		return nil, zero, err
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, zero, errHandshake(err) // tampered msg1, wrong static, …
	}
	peer := hs.PeerStatic()
	if len(peer) != 32 {
		return nil, zero, errHandshake(errors.New("missing client static"))
	}
	var pub [32]byte
	copy(pub[:], peer)
	return &ServerOneShot{hs: hs, verifier: verifier}, pub, nil
}

// Transcript mirrors ClientOneShot.Transcript.
func (s *ServerOneShot) Transcript() []byte {
	return s.hs.ChannelBinding()
}

// OpenRequest decrypts the sealed request payload (keyed by verifier +
// transcript — a wrong verifier fails authentication here).
func (s *ServerOneShot) OpenRequest(sealed []byte) ([]byte, error) {
	key, err := SealKey(s.verifier, s.hs.ChannelBinding())
	if err != nil {
		return nil, err
	}
	pa, err := NewPacketAEAD(key)
	if err != nil {
		return nil, err
	}
	return pa.Open(0, sealed)
}

// Respond seals frames into msg2's Noise payload and returns the framed
// msg2 — the entire HTTP response body.
func (s *ServerOneShot) Respond(frames []byte) ([]byte, error) {
	msg2, _, _, err := s.hs.WriteMessage(nil, frames)
	if err != nil {
		return nil, errHandshake(err)
	}
	var b bytes.Buffer
	if err := writeHandshakeFrame(&b, msg2); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// SplitHandshakeBody parses a one-shot request body: framed msg1 ‖ the
// sealed request payload (the caller opens the payload with SealKey).
func SplitHandshakeBody(body []byte) (msg1, sealed []byte, err error) {
	r := bytes.NewReader(body)
	msg1, err = readHandshakeFrame(r)
	if err != nil {
		return nil, nil, err
	}
	rest := make([]byte, r.Len())
	if _, err := r.Read(rest); err != nil && err != io.EOF {
		return nil, nil, err
	}
	return msg1, rest, nil
}
