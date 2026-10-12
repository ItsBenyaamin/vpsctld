package auth

import (
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// Normalize prepares a passphrase for derivation (spec §4.13): NFC first
// (macOS NFD keystrokes must derive the same key as Linux NFC), then drop
// every '-' — `vpsctld init` displays the generated passphrase grouped as
// xxxx-xxxx-…, so pasting or retyping the shown string must derive the
// same verifier as the raw 24 chars.
func Normalize(passphrase string) string {
	return strings.ReplaceAll(norm.NFC.String(passphrase), "-", "")
}

// KDF derives the 32-byte passphrase verifier: Argon2id(Normalize(passphrase),
// salt) with time=3, memory=64 MiB, threads=4 (spec §4 invariant 4/9).
// The server stores this output; the passphrase itself is never stored.
func KDF(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(Normalize(passphrase)), salt, 3, 64*1024, 4, 32)
}
