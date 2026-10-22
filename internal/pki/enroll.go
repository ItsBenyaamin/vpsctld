package pki

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"vpscontroller/internal/config"
)

// EnrollFile is the PUBLIC bootstrap file (spec §5.3). It contains no
// secrets; it does need to be authentic (H3 — verify fingerprints at setup).
type EnrollFile struct {
	Version        int    `json:"version"`
	Host           string `json:"host"`
	IP             string `json:"ip,omitempty"`            // public IP (direct, no reverse proxy)
	ReverseProxy   bool   `json:"reverse_proxy,omitempty"` // domain reachable via nginx/etc
	WSPath         string `json:"ws_path,omitempty"`       // WebSocket upgrade path (default /ws)
	Port           int    `json:"port"`
	Protocol       string `json:"protocol"`
	ServerNoisePub []byte `json:"server_noise_pub"`
	ServerVerifyCA []byte `json:"server_verify_ca_pem"`
	Salt           []byte `json:"salt"`
}

// EffectiveWSPath is the upgrade path to dial for this server; older
// enrollment files predate the field and mean the historical /ws.
func (e *EnrollFile) EffectiveWSPath() string {
	if e.WSPath == "" {
		return "/ws"
	}
	return e.WSPath
}

// WriteEnrollFile writes the public JSON enrollment file (0644).
func WriteEnrollFile(path string, e EnrollFile) error {
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	return writeFile0644(path, b)
}

// ReadEnrollFile strict-decodes the enrollment file and gates the version.
func ReadEnrollFile(path string) (*EnrollFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var e EnrollFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("unsupported enrollment file version: %w", err)
	}
	if e.Version != 1 {
		return nil, errors.New("unsupported enrollment file version")
	}
	if e.WSPath != "" {
		if err := config.ValidateWSPath(e.WSPath); err != nil {
			return nil, fmt.Errorf("enrollment file: %w", err)
		}
	}
	return &e, nil
}

// SignCSR signs a 1-year ClientAuth certificate from a client's CSR.
// The private key never leaves the client (spec §5.3).
func SignCSR(csrPEM []byte, deviceName, dataDir string) (certPEM []byte, serialHex string, err error) {
	serial, err := newSerial()
	if err != nil {
		return nil, "", err
	}
	certPEM, err = signCSRWithSerial(csrPEM, deviceName, serial, dataDir)
	if err != nil {
		return nil, "", err
	}
	return certPEM, fmt.Sprintf("%032x", serial), nil
}

// RenewClientCert re-signs an EXISTING device's CSR with the SAME serial
// (H5): the allowlist entry (serial + SPKI pin) never changes; only the
// certificate's validity window refreshes. Callers must already have
// verified the CSR's pubkey against the allowlisted SPKI.
func RenewClientCert(csrPEM []byte, deviceName, serialHex, dataDir string) ([]byte, error) {
	serial, ok := new(big.Int).SetString(serialHex, 16)
	if !ok || serial.Sign() <= 0 {
		return nil, errors.New("invalid serial")
	}
	return signCSRWithSerial(csrPEM, deviceName, serial, dataDir)
}

func signCSRWithSerial(csrPEM []byte, deviceName string, serial *big.Int, dataDir string) ([]byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, errors.New("invalid csr: not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid csr: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid csr signature: %w", err)
	}
	if _, ok := csr.PublicKey.(ed25519.PublicKey); !ok {
		return nil, errors.New("csr key must be ed25519")
	}
	caCert, caKey, err := loadCA(dataDir)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkixName(deviceName),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(certValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	return pemEncodeDER(der), nil
}
