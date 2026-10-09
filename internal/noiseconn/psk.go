// PSK handshake for LAN sync pairing (spec §6.5). XX (not KK): neither
// static is pre-shared at first contact, so KK is impossible — the 32-byte
// code-derived PSK is the only shared secret and the authenticator.
// Statics are random per handshake; identity comes solely from the PSK.
package noiseconn

import (
	"crypto/rand"
	"errors"
	"io"

	"github.com/flynn/noise"
)

// syncPrologue is mixed into pairing handshakes only — distinct from the IK
// Prologue so a pairing transcript can never be replayed as a session.
const syncPrologue = "vpsctl-sync-v1"

func pskConfig(initiator bool, psk []byte) (noise.Config, error) {
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
	static, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		return noise.Config{}, err
	}
	return noise.Config{
		CipherSuite:           cs,
		Pattern:               noise.HandshakeXX,
		Initiator:             initiator,
		Prologue:              []byte(syncPrologue),
		PresharedKey:          psk,
		PresharedKeyPlacement: 0,
		StaticKeypair:         static,
	}, nil
}

// PSKStream runs a Noise XX+PSK handshake over rw and returns the encrypted
// stream. A wrong PSK fails the handshake in both directions — no payload is
// ever accepted. Close() closes rw when it is an io.Closer.
func PSKStream(rw io.ReadWriter, psk []byte, initiator bool) (*Stream, error) {
	cfg, err := pskConfig(initiator, psk)
	if err != nil {
		return nil, err
	}
	hs, err := noise.NewHandshakeState(cfg)
	if err != nil {
		return nil, err
	}
	closer, _ := rw.(io.Closer)
	r, w := io.Reader(rw), io.Writer(rw)

	if initiator {
		msg1, _, _, err := hs.WriteMessage(nil, nil)
		if err != nil {
			return nil, errHandshake(err)
		}
		if err := writeHandshakeFrame(w, msg1); err != nil {
			return nil, err
		}
		msg2, err := readHandshakeFrame(r)
		if err != nil {
			return nil, errHandshake(err)
		}
		payload, _, _, err := hs.ReadMessage(nil, msg2)
		if err != nil {
			return nil, errHandshake(err) // wrong PSK lands here
		}
		if len(payload) != 0 {
			return nil, errHandshake(errors.New("unexpected handshake payload"))
		}
		msg3, cs1, cs2, err := hs.WriteMessage(nil, nil)
		if err != nil {
			return nil, errHandshake(err)
		}
		if cs1 == nil || cs2 == nil {
			return nil, errHandshake(errors.New("handshake incomplete"))
		}
		if err := writeHandshakeFrame(w, msg3); err != nil {
			return nil, err
		}
		return &Stream{r: r, w: w, closer: closer, send: cs1, recv: cs2}, nil
	}

	msg1, err := readHandshakeFrame(r)
	if err != nil {
		return nil, errHandshake(err)
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, errHandshake(err)
	}
	msg2, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, errHandshake(err)
	}
	if err := writeHandshakeFrame(w, msg2); err != nil {
		return nil, err
	}
	msg3, err := readHandshakeFrame(r)
	if err != nil {
		return nil, errHandshake(err) // wrong PSK: initiator abandoned msg3
	}
	payload, cs1, cs2, err := hs.ReadMessage(nil, msg3)
	if err != nil {
		return nil, errHandshake(err)
	}
	if len(payload) != 0 {
		return nil, errHandshake(errors.New("unexpected handshake payload"))
	}
	if cs1 == nil || cs2 == nil {
		return nil, errHandshake(errors.New("handshake incomplete"))
	}
	// cs1 encrypts initiator→responder, cs2 responder→initiator.
	return &Stream{r: r, w: w, closer: closer, send: cs2, recv: cs1}, nil
}
