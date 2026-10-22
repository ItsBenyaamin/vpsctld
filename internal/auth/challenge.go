package auth

import (
	"crypto/hmac"
	"crypto/sha256"

	"vpscontroller/internal/protocol"
)

// Response computes HMAC-SHA256(kdfKey, nonce) — the 32-byte challenge reply.
func Response(kdfKey, nonce []byte) []byte {
	m := hmac.New(sha256.New, kdfKey)
	m.Write(nonce)
	return m.Sum(nil)
}

// Verify checks a challenge reply in constant time.
func Verify(kdfKey, nonce, got []byte) bool {
	want := Response(kdfKey, nonce)
	if len(got) != len(want) {
		return false
	}
	return hmac.Equal(got, want)
}

// EnrollProof binds the enrollment material to the challenge nonce. The
// generic challenge reply proves the passphrase but can be relayed; this
// proof cannot be produced for an attacker-chosen CSR without the verifier.
func EnrollProof(kdfKey, nonce []byte, h *protocol.Hello) []byte {
	m := hmac.New(sha256.New, kdfKey)
	m.Write([]byte("vpscontroller/enroll/v1\x00"))
	m.Write(nonce)
	m.Write(h.CSR)
	m.Write(h.NoisePub)
	m.Write([]byte(h.DeviceName))
	return m.Sum(nil)
}

// VerifyEnrollProof checks an enrollment proof in constant time.
func VerifyEnrollProof(kdfKey, nonce []byte, h *protocol.Hello) bool {
	want := EnrollProof(kdfKey, nonce, h)
	return hmac.Equal(h.Proof, want)
}
