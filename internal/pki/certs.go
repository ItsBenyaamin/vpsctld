package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	caValidity   = 5 * 365 * 24 * time.Hour // CA: 5 years
	certValidity = 365 * 24 * time.Hour     // issued certs: 1 year
)

func writeFile0600(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func pemEncode(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func pemEncodeKey(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// pemEncodeDER wraps a raw certificate DER as a PEM CERTIFICATE block.
func pemEncodeDER(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// writeFile0644 writes a public (non-secret) file such as client.enroll.
func writeFile0644(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// pkixName builds the certificate subject for a device.
func pkixName(deviceName string) pkix.Name {
	return pkix.Name{CommonName: deviceName}
}

// x509PKCS8 marshals an Ed25519 private key as PKCS#8 PEM body.
func x509PKCS8(k ed25519.PrivateKey) ([]byte, error) {
	return x509.MarshalPKCS8PrivateKey(k)
}

func loadCert(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM in %q", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM in %q", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an ed25519 key")
	}
	return ek, nil
}

func newSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128) // random 128-bit serial
	return rand.Int(rand.Reader, limit)
}

// sanSplit classifies one hostname as a DNS name or an IP for the cert SAN.
func sanSplit(host string, dns *[]string, ips *[]net.IP) {
	if host == "" {
		return
	}
	if ip := net.ParseIP(host); ip != nil {
		*ips = append(*ips, ip)
		return
	}
	*dns = append(*dns, host)
}

// hostSANs is the single-address case (kept for tests/callers with only a
// domain or only an IP).
func hostSANs(host string) ([]string, []net.IP) {
	var dns []string
	var ips []net.IP
	sanSplit(host, &dns, &ips)
	return dns, ips
}

// validateHost rejects a host that must never reach the server cert SAN.
// x509.CreateCertificate does NOT validate DNSNames entries (unlike
// Certificate.AddDNSName), so a malformed or wildcard host would otherwise be
// written into the SAN verbatim and silently brick every client (the resulting
// HostnameError is the never-retry class) or widen trust to unintended names.
// Called from Init and Renew so both paths reject before minting a cert.
func validateHost(host string) error {
	if host == "" {
		return errors.New("host must not be empty")
	}
	// An IP host is fine — it lands in IPAddresses via sanSplit, not DNSNames.
	if net.ParseIP(host) != nil {
		return nil
	}
	if len(host) > 253 {
		return errors.New("host too long (max 253 characters)")
	}
	// Wildcards are not a documented feature and would widen the cert to every
	// name in the set, so reject them explicitly.
	if strings.HasPrefix(host, "*.") || strings.Contains(host, "*") {
		return errors.New("host must not contain a wildcard (*)")
	}
	if strings.HasSuffix(host, ".") {
		host = strings.TrimSuffix(host, ".") // allow a single trailing dot (FQDN)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return errors.New("host has an empty label (consecutive dots)")
		}
		if len(label) > 63 {
			return errors.New("host label too long (max 63 characters)")
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return errors.New("host label must not start or end with a hyphen")
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
				(r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return fmt.Errorf("host contains invalid character %q", r)
		}
	}
	return nil
}

// newServerCert signs a 1-year server certificate (EKU ServerAuth).
//
// SAN carries BOTH addresses when both are known: the domain (DNSName) and
// the public IP (IPAddresses). This is what lets a client dial either path —
// domain via the reverse proxy, or the IP directly — and validate the same
// cert. ServerName on the wire stays the domain when present; the IP-SAN
// covers the direct-dial case (design review 2026-10-11).
func newServerCert(
	host, ip string,
	caCert *x509.Certificate,
	caKey ed25519.PrivateKey,
	serverPub ed25519.PublicKey,
) ([]byte, error) {
	pub := serverPub
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	var dns []string
	var ips []net.IP
	sanSplit(host, &dns, &ips)
	sanSplit(ip, &dns, &ips)
	// Cert subject CN: prefer the domain (what an operator recognizes).
	cn := host
	if cn == "" {
		cn = ip
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(certValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return nil, err
	}
	return der, nil
}

// newCA creates a self-signed CA certificate/key pair (Ed25519, 5 years).
func newCA() (*x509.Certificate, ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "vpsctld CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert, pub, priv, nil
}

// loadCA returns the CA certificate and key from dataDir/keys.
func loadCA(dataDir string) (*x509.Certificate, ed25519.PrivateKey, error) {
	cert, err := loadCert(filepath.Join(dataDir, "keys", "ca.crt"))
	if err != nil {
		return nil, nil, err
	}
	key, err := loadKey(filepath.Join(dataDir, "keys", "ca.key"))
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}
