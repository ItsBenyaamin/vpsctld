package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"

	"vpscontroller/internal/auth"
)

const exportMagic = "VPSX"

// ErrNotExport / ErrBadPassphrase are asserted verbatim by tests (plan Task 7).
var (
	ErrNotExport     = errors.New("not an export file")
	ErrBadPassphrase = errors.New("cannot decrypt export — wrong passphrase")
)

// Export seals a whole vault under a fresh export passphrase:
// VPSX ‖ ver ‖ 16B salt ‖ 12B nonce ‖ GCM(auth.KDF(passphrase, salt), JSON(d)).
func Export(d Data, passphrase string) ([]byte, error) {
	if err := ValidatePassword(passphrase); err != nil {
		return nil, err
	}
	pt, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	key := auth.KDF(passphrase, salt)
	gcm, err := newGCM(key)
	if err != nil {
		zero(key)
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, pt, nil)
	zero(key)

	buf := make([]byte, 0, 4+1+saltLen+nonceLen+len(ct))
	buf = append(buf, exportMagic...)
	buf = append(buf, byte(version))
	buf = append(buf, salt...)
	buf = append(buf, nonce...)
	buf = append(buf, ct...)
	return buf, nil
}

// Import unseals an export produced by Export. Magic/version are checked
// before any KDF work; a GCM failure is reported as ErrBadPassphrase
// (an export carries no verifier, so tampering and a wrong passphrase are
// indistinguishable — both are a hard error, spec §4 invariant 9).
func Import(data []byte, passphrase string) (*Data, error) {
	const hdr = 4 + 1 + saltLen + nonceLen
	if len(data) < 4 || !bytes.Equal(data[:4], []byte(exportMagic)) {
		return nil, ErrNotExport
	}
	if len(data) < hdr+16 { // magic + ver + salt + nonce + GCM tag
		return nil, ErrNotExport
	}
	if data[4] != version {
		return nil, ErrVersion
	}
	salt := data[5 : 5+saltLen]
	nonce := data[5+saltLen : hdr]
	ct := data[hdr:]

	key := auth.KDF(passphrase, salt)
	gcm, err := newGCM(key)
	if err != nil {
		zero(key)
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		zero(key)
		return nil, ErrBadPassphrase
	}
	zero(key) // the derived key is spent; don't leave it on the heap
	var d Data
	if err := json.Unmarshal(pt, &d); err != nil {
		return nil, ErrNotExport
	}
	return &d, nil
}
