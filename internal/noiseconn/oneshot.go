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
// know. Response frames ride inside msg2's Noise payload when they are
// small; the one-shot bulk reply (larger than flynn/noise's MaxMsgLen) rides
// beside msg2, sealed under the same key at nonce 1 (the request used nonce
// 0 — one seal per key+nonce, never two).

// oneshotKeyInfo labels the HKDF expansion of (verifier, transcript) into the
// one-shot request-payload key (plan T13).
const oneshotKeyInfo = "vpsctl-http-v1"

// SealKey derives the request-payload key for one one-shot HTTP handshake.
func SealKey(verifier, transcript []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, verifier, transcript, oneshotKeyInfo, 32)
}

// ClientOneShot is one request's IK state: msg1 already written, payload
// sealed beside it, msg2 (plus an optional bulk sidecar frame) consumed from
// the response body. key is the shared seal key derived right after msg1 —
// the fixed one-script transcript point — saved so Finish, which runs after
// msg2 has moved h, still opens under the same key.
type ClientOneShot struct {
	hs       *noise.HandshakeState
	verifier []byte
	msg1     []byte
	key      []byte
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
	key, err := SealKey(verifier, hs.ChannelBinding())
	if err != nil {
		return nil, err
	}
	return &ClientOneShot{hs: hs, verifier: verifier, msg1: msg1, key: key}, nil
}

// Transcript is the channel binding pinned right after msg1 — what the
// request HMAC covers (both sides derive it the same way, so the value
// cannot cover itself, spec §5.6).
func (c *ClientOneShot) Transcript() []byte {
	return c.hs.ChannelBinding()
}

// oneShotRespNonce is the sidecar nonce: the request sealed at nonce 0, the
// reply at nonce 1 — same key, never the same nonce.
const oneShotRespNonce = 1

// Body builds the request body: framed msg1 ‖ sealed payload.
func (c *ClientOneShot) Body(payload []byte) ([]byte, error) {
	pa, err := NewPacketAEAD(c.key)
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

// Finish consumes the response body and returns the response frames: the
// inline shape (frames inside msg2) or the bulk sidecar shape (msg2 empty,
// frames in a trailing wide AEAD frame). A wrong pinned server key or a
// tampered response fails here.
func (c *ClientOneShot) Finish(respBody []byte) ([]byte, error) {
	r := bytes.NewReader(respBody)
	msg2, err := readHandshakeFrameUpTo(r, maxHandshakeExt)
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
	if r.Len() == 0 {
		return payload, nil // the legacy inline reply
	}
	sealed, err := readHandshakeFrameUpTo(r, maxHandshakeExt)
	if err != nil {
		return nil, err
	}
	pa, err := NewPacketAEAD(c.key)
	if err != nil {
		return nil, err
	}
	return pa.Open(oneShotRespNonce, sealed)
}

// ServerOneShot is one request's responder state; key is pinned like the
// client's (same derivation point, both sides agree).
type ServerOneShot struct {
	hs       *noise.HandshakeState
	verifier []byte
	key      []byte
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
	key, err := SealKey(verifier, hs.ChannelBinding())
	if err != nil {
		return nil, zero, err
	}
	return &ServerOneShot{hs: hs, verifier: verifier, key: key}, pub, nil
}

// Transcript mirrors ClientOneShot.Transcript.
func (s *ServerOneShot) Transcript() []byte {
	return s.hs.ChannelBinding()
}

// OpenRequest decrypts the sealed request payload (keyed by verifier +
// transcript — a wrong verifier fails authentication here).
func (s *ServerOneShot) OpenRequest(sealed []byte) ([]byte, error) {
	pa, err := NewPacketAEAD(s.key)
	if err != nil {
		return nil, err
	}
	return pa.Open(0, sealed)
}

// Respond seals the reply frames and returns the entire HTTP response body.
// Small replies ride inside msg2's Noise payload (the pre-bulk shape); a
// one-shot bulk reply exceeds MaxMsgLen, so msg2 stays payload-empty while
// the frames ride beside it in a wide AEAD sidecar frame (unsealed by
// Finish's trailing-bytes branch).
func (s *ServerOneShot) Respond(frames []byte) ([]byte, error) {
	if len(frames)+128 <= noise.MaxMsgLen {
		msg2, _, _, err := s.hs.WriteMessage(nil, frames)
		if err != nil {
			return nil, errHandshake(err)
		}
		var b bytes.Buffer
		if err := writeHandshakeFrameWide(&b, msg2); err != nil {
			return nil, err
		}
		return b.Bytes(), nil
	}
	pa, err := NewPacketAEAD(s.key)
	if err != nil {
		return nil, err
	}
	sidecar := pa.Seal(oneShotRespNonce, frames)
	msg2, _, _, err := s.hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, errHandshake(err)
	}
	var b bytes.Buffer
	if err := writeHandshakeFrame(&b, msg2); err != nil {
		return nil, err
	}
	if err := writeHandshakeFrameWide(&b, sidecar); err != nil {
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
