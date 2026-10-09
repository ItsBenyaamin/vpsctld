package auth

import (
	"golang.org/x/crypto/argon2"
)

// KDF derives the 32-byte passphrase verifier: Argon2id(passphrase, salt)
// with time=3, memory=64 MiB, threads=4 (spec §4 invariant 4/9).
// The server stores this output; the passphrase itself is never stored.
func KDF(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, 32)
}
