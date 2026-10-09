package noiseconn

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	"github.com/flynn/noise"
)

func mustKey(t *testing.T) *noise.DHKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &noise.DHKey{Private: k.Bytes(), Public: k.PublicKey().Bytes()}
}

func TestOneShotRoundTrip(t *testing.T) {
	cs := mustKey(t)
	ss := mustKey(t)
	verifier := bytes.Repeat([]byte{0x42}, 32)
	var serverPub [32]byte
	copy(serverPub[:], ss.Public)

	co, err := NewClientOneShot(cs, serverPub, verifier)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"frames":"sealed request"}`)
	body, err := co.Body(payload)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, payload) {
		t.Fatal("request payload visible on the wire")
	}

	msg1, sealed, err := SplitHandshakeBody(body)
	if err != nil {
		t.Fatal(err)
	}
	so, peer, err := NewServerOneShot(msg1, ss, verifier)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(peer[:], cs.Public) {
		t.Fatal("server extracted the wrong client static")
	}
	got, err := so.OpenRequest(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload round-trip mismatch: %q", got)
	}
	if !bytes.Equal(so.Transcript(), co.Transcript()) {
		t.Fatal("transcripts diverged")
	}

	respFrames := []byte("server response frames")
	msg2body, err := so.Respond(respFrames)
	if err != nil {
		t.Fatal(err)
	}
	frames, err := co.Finish(msg2body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frames, respFrames) {
		t.Fatalf("response round-trip mismatch: %q", frames)
	}
}

func TestOneShotWrongVerifierRejected(t *testing.T) {
	cs := mustKey(t)
	ss := mustKey(t)
	good := bytes.Repeat([]byte{0x42}, 32)
	bad := bytes.Repeat([]byte{0x43}, 32)
	var serverPub [32]byte
	copy(serverPub[:], ss.Public)

	co, err := NewClientOneShot(cs, serverPub, good)
	if err != nil {
		t.Fatal(err)
	}
	body, err := co.Body([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	msg1, sealed, err := SplitHandshakeBody(body)
	if err != nil {
		t.Fatal(err)
	}
	so, _, err := NewServerOneShot(msg1, ss, bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := so.OpenRequest(sealed); err == nil {
		t.Fatal("wrong verifier must not open the payload")
	}
}
