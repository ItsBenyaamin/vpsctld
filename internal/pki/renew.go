package pki

import (
	"crypto/ed25519"
	"path/filepath"

	"vpscontroller/internal/config"
)

// Renew re-signs the SERVER cert only (1 year, SAN from config.Host) from the
// stored key — offline, no client contact (H5: client certs are never touched
// server-side; devices refresh their own certs via authenticated
// `vpsctl renew` keeping serial + pubkey).
func Renew(dataDir string) error {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return err
	}
	caCert, caKey, err := loadCA(dataDir)
	if err != nil {
		return err
	}
	serverKey, err := loadKey(filepath.Join(dataDir, "keys", "server.key"))
	if err != nil {
		return err
	}
	serverPub := ed25519.PublicKey(serverKey[32:])
	der, err := newServerCert(cfg.Host, caCert, caKey, serverPub)
	if err != nil {
		return err
	}
	return writeFile0600(filepath.Join(dataDir, "keys", "server.crt"), pemEncodeDER(der))
}
