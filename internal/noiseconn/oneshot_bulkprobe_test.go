package noiseconn

import (
	"bytes"
	"testing"
)

// TestOneShotLargePayload probes the one-shot IK handshake with payloads
// comparable to a one-shot bulk transfer, isolating Respond's limit (the
// "bad handshake state" the httpbulk test surfaced).
func TestOneShotLargePayload(t *testing.T) {
	for _, size := range []int{8 << 10, 32 << 10, 96 << 10, 1 << 20} {
		payload := bytes.Repeat([]byte{0xA5}, size)
		verifier := bytes.Repeat([]byte{7}, 64)
		cstatic := mustKey(t)
		var spub [32]byte
		copy(spub[:], cstatic.Public)

		cl, err := NewClientOneShot(cstatic, spub, verifier)
		if err != nil {
			t.Fatalf("client: %v", err)
		}
		body, err := cl.Body(payload)
		if err != nil {
			t.Fatalf("body %d: %v", size, err)
		}
		msg1, sealed, err := SplitHandshakeBody(body)
		if err != nil {
			t.Fatalf("split %d: %v", size, err)
		}
		srv, peer, err := NewServerOneShot(msg1, cstatic, verifier)
		if err != nil {
			t.Fatalf("server %d: %v", size, err)
		}
		_ = peer
		plaintext, err := srv.OpenRequest(sealed)
		if err != nil {
			t.Fatalf("open %d: %v", size, err)
		}
		if !bytes.Equal(plaintext, payload) {
			t.Fatalf("open %d: payload differs", size)
		}
		resp := bytes.Repeat([]byte{0x5A}, size)
		msg2, rerr := srv.Respond(resp)
		if rerr != nil {
			t.Fatalf("respond %d: %v", size, rerr)
		}
		frames, ferr := cl.Finish(msg2)
		if ferr != nil {
			t.Fatalf("finish %d: %v", size, ferr)
		}
		if !bytes.Equal(frames, resp) {
			t.Fatalf("finish %d: frame differs", size)
		}
	}
}
