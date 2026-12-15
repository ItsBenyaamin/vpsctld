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

	"golang.org/x/crypto/chacha20poly1305"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/config"
)

// EnrollFile is the bootstrap payload. It is never written in
// the clear: on disk it is wrapped in enrollEnvelope, an XChaCha20-Poly1305
// AEAD keyed by the connection passphrase, so the server's addresses, CA,
// Noise public key and verifier salt stay confidential. It still must be
// authentic — but the AEAD tag now proves that, with the H3 fingerprint
// comparison kept as defense in depth.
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

// enrollFormat tags the envelope so a plaintext (or foreign) file decodes
// to a clear error instead of a cryptography failure.
const enrollFormat = "vpsctld-enroll-v1"

// enrollEnvelope is the on-disk file: only the material needed to derive the
// key is cleartext. kdf_salt is a fresh random salt (NOT the verifier salt,
// which lives inside the ciphertext — reusing one salt for the wire-sent
// verifier and the file key would leak the key), nonce is the XChaCha20
// nonce, and ciphertext is the EnrollFile JSON.
type enrollEnvelope struct {
	Format     string `json:"format"`
	KDFSalt    []byte `json:"kdf_salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// enrollAAD binds the cleartext header to the ciphertext, so tampering with
// the format tag or the KDF salt fails the tag rather than silently
// deriving a different key.
func enrollAAD(kdfSalt []byte) []byte {
	return append([]byte(enrollFormat), kdfSalt...)
}

// EffectiveWSPath is the upgrade path to dial for this server; older
// enrollment files predate the field and mean the historical /ws.
func (e *EnrollFile) EffectiveWSPath() string {
	if e.WSPath == "" {
		return "/ws"
	}
	return e.WSPath
}

// WriteEnrollFile encrypts the payload under a key derived from passphrase
// (Argon2id, auth.KDF's parameters) and writes the JSON envelope (0644 —
// the file is meant to be copied; its contents are now safe).
func WriteEnrollFile(path string, e EnrollFile, passphrase string) error {
	// "" when all five transports are allowed (profile auto-ladder); the
	// alias "all" normalizes to "" so a stored profile never pins to a
	// nonexistent transport named "all".
	if e.Protocol == "all" {
		e.Protocol = ""
	}
	payload, err := json.Marshal(e)
	if err != nil {
		return err
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	aead, err := chacha20poly1305.NewX(auth.KDF(passphrase, salt))
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	env := enrollEnvelope{
		Format:     enrollFormat,
		KDFSalt:    salt,
		Nonce:      nonce,
		Ciphertext: aead.Seal(nil, nonce, payload, enrollAAD(salt)),
	}
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return writeFile0644(path, b)
}

// ReadEnrollFile decrypts the enrollment file with the connection
// passphrase and decodes the payload (the version, ws path and protocol
// gated). Unknown payload fields are ignored so files written by older
// builds still open; the envelope itself stays strict-decoded below.
func ReadEnrollFile(path, passphrase string) (*EnrollFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env enrollEnvelope
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, errors.New("not an encrypted enrollment file — regenerate it with `vpsctld enroll-file`")
	}
	if env.Format != enrollFormat {
		return nil, fmt.Errorf("unsupported enrollment file format %q", env.Format)
	}
	if len(env.KDFSalt) == 0 || len(env.Nonce) == 0 || len(env.Ciphertext) == 0 {
		return nil, errors.New("enrollment file corrupt: incomplete envelope")
	}
	aead, err := chacha20poly1305.NewX(auth.KDF(passphrase, env.KDFSalt))
	if err != nil {
		return nil, err
	}
	payload, err := aead.Open(nil, env.Nonce, env.Ciphertext, enrollAAD(env.KDFSalt))
	if err != nil {
		return nil, errors.New("cannot decrypt client.enroll — wrong passphrase or corrupt file")
	}
	var e EnrollFile
	pdec := json.NewDecoder(bytes.NewReader(payload))
	if err := pdec.Decode(&e); err != nil {
		return nil, fmt.Errorf("enrollment file corrupt: %w", err)
	}
	if e.Version != 1 {
		return nil, errors.New("unsupported enrollment file version")
	}
	if e.WSPath != "" {
		if err := config.ValidateWSPath(e.WSPath); err != nil {
			return nil, fmt.Errorf("enrollment file: %w", err)
		}
	}
	// Empty is OK (pre-feature files): the client then auto-fails-over.
	// A bogus value would pin every later dial to a transport that does
	// not exist, so refuse it here with a clear error.
	switch e.Protocol {
	case "", "tcp", "ws", "grpc", "wsn", "http":
	case "all":
		e.Protocol = ""
	default:
		return nil, fmt.Errorf("enrollment file: unsupported protocol %q (want tcp, ws, grpc, wsn or http)", e.Protocol)
	}
	return &e, nil
}

// SignCSR signs a 1-year ClientAuth certificate from a client's CSR.
// The private key never leaves the client.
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
// : the allowlist entry (serial + SPKI pin) never changes; only the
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
