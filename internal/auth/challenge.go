package auth

import (
	"crypto/hmac"
	"crypto/sha256"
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
