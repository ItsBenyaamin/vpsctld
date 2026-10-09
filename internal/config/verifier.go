package config

import (
	"errors"
	"os"
	"path/filepath"

	"vpscontroller/internal/auth"
)

// WriteVerifier derives Argon2id(passphrase, salt) and stores the 32-byte
// non-reversible verifier at keys/verifier (0600). The passphrase itself is
// never written; no master.key exists (spec §4 invariant 4, C1-old).
func WriteVerifier(dir, passphrase string) error {
	s, err := loadNoPerms(dir)
	if err != nil {
		return err
	}
	v := auth.KDF(passphrase, s.Salt)
	return writeFileAtomic(filepath.Join(dir, "keys", "verifier"), v, 0o600)
}

// LoadVerifier returns the stored 32-byte verifier.
func LoadVerifier(dir string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, "keys", "verifier"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("verifier missing or corrupt — run vpsctld init")
		}
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("verifier missing or corrupt — run vpsctld init")
	}
	return b, nil
}
