package auth

import (
	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// KDF derives the 32-byte passphrase verifier: Argon2id(passphrase, salt)
// with time=3, memory=64 MiB, threads=4 (spec §4 invariant 4/9).
// The server stores this output; the passphrase itself is never stored.
// Passphrases are NFC-normalized first (spec §4.13): macOS NFD keystrokes
// must derive the same key as Linux NFC.
func KDF(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(norm.NFC.String(passphrase)), salt, 3, 64*1024, 4, 32)
}
