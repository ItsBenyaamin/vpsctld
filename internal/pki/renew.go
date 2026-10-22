package pki

import (
	"crypto/ed25519"
	"fmt"
	"net"
	"path/filepath"

	"vpscontroller/internal/config"
)

// Renew re-signs the SERVER cert only (1 year, SAN from config.Host + IP)
// from the stored key — offline, no client contact (H5: client certs are
// never touched server-side; devices refresh their own certs via
// authenticated `vpsctl renew` keeping serial + pubkey).
//
// Passing a non-empty host or ip updates config first, then re-signs the
// cert with the new SAN. This is the supported way to change the advertised
// domain/IP without a full re-init: the CA and every device stay valid, and
// a following `vpsctld enroll-file` re-emits the public bootstrap with the
// new address (design review 2026-10-11).
func Renew(dataDir, host, ip string) error {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return err
	}
	if host != "" || ip != "" {
		if host != "" {
			// Reject a bad host BEFORE writing config or minting a cert: a
			// malformed SAN here would silently brick every client.
			if err := validateHost(host); err != nil {
				return fmt.Errorf("--host: %w", err)
			}
			cfg.Host = host
		}
		if ip != "" {
			if net.ParseIP(ip) == nil {
				return fmt.Errorf("--ip %q is not a valid IP address", ip)
			}
			cfg.IP = ip
		}
		if err := cfg.Save(dataDir); err != nil {
			return err
		}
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
	der, err := newServerCert(cfg.Host, cfg.IP, caCert, caKey, serverPub)
	if err != nil {
		return err
	}
	return writeFile0600(filepath.Join(dataDir, "keys", "server.crt"), pemEncodeDER(der))
}
