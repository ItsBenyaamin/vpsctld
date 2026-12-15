package pki

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/config"
)

// InitOptions configures Init.
type InitOptions struct {
	DataDir             string
	Host                string
	IP                  string // public IP (direct dial, no reverse proxy)
	ReverseProxy        bool   // domain is reachable through nginx/etc
	Bind                string
	DefaultProtocol     string
	WSPath              string
	Port                int
	MaxSessions         int
	MaxConnections      int
	MaxConnectionsPerIP int
	MaxHandshakes       int
	Passphrase          string
	// Hardened enables hardened AEAD framing (hf1) on streams. Off by default
	// so a freshly installed daemon keeps the legacy wire for old clients.
	Hardened      bool
	GenPassphrase bool
	EnrollOut     string
	Force         bool
	Out           io.Writer // defaults to os.Stdout
}

// alphabet is the generator's base32 alphabet (≈120 bits over 24 chars).
const alphabet = "abcdefghijklmnopqrstuvwxyz234567"

// GenPassphrase returns 24 random base32 chars (~120 bits).
func GenPassphrase() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b), nil
}

// VerifyPassphrasePolicy enforces the ≥16 char rule on the effective secret
// (NFC, dashes stripped — same normalization the KDF applies).
func VerifyPassphrasePolicy(p string) error {
	if len([]rune(auth.Normalize(p))) < 16 {
		return errors.New("passphrase too short — minimum 16 characters")
	}
	return nil
}

// FingerprintHex returns the SHA-256 of b as lowercase hex.
func FingerprintHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// initMaterial is the key material minted before it is persisted.
type initMaterial struct {
	caCert     *x509.Certificate
	caKey      ed25519.PrivateKey
	serverDER  []byte
	serverPriv ed25519.PrivateKey
	noisePriv  *ecdh.PrivateKey
	salt       []byte
}

// validateInitOptions applies defaults and validates the init options.
func validateInitOptions(o *InitOptions) error {
	if o.DataDir == "" || o.Host == "" {
		return errors.New("init requires --data-dir and --host")
	}
	if err := validateHost(o.Host); err != nil {
		return fmt.Errorf("--host: %w", err)
	}
	if o.IP != "" && net.ParseIP(o.IP) == nil {
		return fmt.Errorf("--ip %q is not a valid IP address", o.IP)
	}
	if o.Bind == "" {
		o.Bind = "0.0.0.0"
	}
	// "" or "all" = listen on all five transports (stored as ""); a named
	// protocol means the server listens only on it and enrolled clients pin
	// strictly to it.
	normalized, err := config.NormalizeDefaultProtocol(o.DefaultProtocol)
	if err != nil {
		return fmt.Errorf("--protocol %w", err)
	}
	o.DefaultProtocol = normalized
	if o.WSPath == "" {
		o.WSPath = "/ws"
	}
	if err := config.ValidateWSPath(o.WSPath); err != nil {
		return fmt.Errorf("--ws-path: %w", err)
	}
	if o.Port == 0 {
		o.Port = 443
	}
	if _, err := os.Stat(filepath.Join(o.DataDir, "config.json")); err == nil && !o.Force {
		return errors.New("already initialized — use --force to overwrite")
	}
	return nil
}

// resolvePassphrase generates (when requested) and enforces the passphrase policy.
func resolvePassphrase(o InitOptions, out io.Writer) (string, error) {
	passphrase := o.Passphrase
	if passphrase == "" && o.GenPassphrase {
		g, err := GenPassphrase()
		if err != nil {
			return "", err
		}
		passphrase = g
		fmt.Fprintf(out, "generated passphrase (store it now, it is never shown again):\n  %s\n\n", groupPassphrase(g))
	}
	if err := VerifyPassphrasePolicy(passphrase); err != nil {
		return "", err
	}
	return passphrase, nil
}

// prepareDataDir creates the data dir 0700 and refuses a non-root-owned dir
// when running as root; the keys dir is created alongside it.
func prepareDataDir(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		return err
	}
	if err := config.CheckDataDirOwner(dataDir); err != nil {
		return err
	}
	keysDir := filepath.Join(dataDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return err
	}
	return os.Chmod(keysDir, 0o700)
}

// generateMaterial mints the CA, server cert/key, Noise key and salt.
func generateMaterial(o InitOptions) (*initMaterial, error) {
	caCert, _, caKey, err := newCA()
	if err != nil {
		return nil, err
	}
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serverDER, err := newServerCert(o.Host, o.IP, caCert, caKey, serverPub)
	if err != nil {
		return nil, err
	}
	noisePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return &initMaterial{
		caCert:     caCert,
		caKey:      caKey,
		serverDER:  serverDER,
		serverPriv: serverPriv,
		noisePriv:  noisePriv,
		salt:       salt,
	}, nil
}

// persistInit writes keys, config, verifier and the encrypted enrollment
// file, returning the enrollment path.
func persistInit(o InitOptions, passphrase string, m *initMaterial) (string, error) {
	enrollOut := o.EnrollOut
	if enrollOut == "" {
		enrollOut = filepath.Join(o.DataDir, "client.enroll")
	}
	err := config.WithLock(o.DataDir, func() error {
		k := func(name string) string { return filepath.Join(o.DataDir, "keys", name) }
		if err := writeFile0600(k("ca.crt"), pemEncodeDER(m.caCert.Raw)); err != nil {
			return err
		}
		caDER, err := x509PKCS8(m.caKey)
		if err != nil {
			return err
		}
		if err := writeFile0600(k("ca.key"), pemEncodeKey(caDER)); err != nil {
			return err
		}
		if err := writeFile0600(k("server.crt"), pemEncodeDER(m.serverDER)); err != nil {
			return err
		}
		srvDER, err := x509PKCS8(m.serverPriv)
		if err != nil {
			return err
		}
		if err := writeFile0600(k("server.key"), pemEncodeKey(srvDER)); err != nil {
			return err
		}
		if err := writeFile0600(k("noise.key"), m.noisePriv.Bytes()); err != nil {
			return err
		}

		s := &config.Server{
			Host:                o.Host,
			IP:                  o.IP,
			ReverseProxy:        o.ReverseProxy,
			Bind:                o.Bind,
			DefaultProtocol:     o.DefaultProtocol,
			WSPath:              o.WSPath,
			Port:                o.Port,
			MaxSessions:         o.MaxSessions,
			MaxConnections:      o.MaxConnections,
			MaxConnectionsPerIP: o.MaxConnectionsPerIP,
			MaxHandshakes:       o.MaxHandshakes,
			Hardened:            o.Hardened,
			Salt:                m.salt,
			Authorized:          []config.Device{},
		}
		if err := s.Save(o.DataDir); err != nil {
			return err
		}
		if err := config.WriteVerifier(o.DataDir, passphrase); err != nil {
			return err
		}
		return WriteEnrollFile(enrollOut, EnrollFile{
			Version:        1,
			Host:           o.Host,
			IP:             o.IP,
			ReverseProxy:   o.ReverseProxy,
			WSPath:         o.WSPath,
			Port:           o.Port,
			Protocol:       o.DefaultProtocol,
			ServerNoisePub: m.noisePriv.PublicKey().Bytes(),
			ServerVerifyCA: pemEncodeDER(m.caCert.Raw),
			Salt:           m.salt,
		}, passphrase)
	})
	if err != nil {
		return "", err
	}
	return enrollOut, nil
}

// Init creates the data dir, CA, server cert, Noise key, verifier,
// config and the ENCRYPTED enrollment file. No client key or cert ever
// exists server-side.
func Init(o InitOptions) error {
	out := o.Out
	if out == nil {
		out = os.Stdout
	}
	if err := validateInitOptions(&o); err != nil {
		return err
	}
	passphrase, err := resolvePassphrase(o, out)
	if err != nil {
		return err
	}
	if err := prepareDataDir(o.DataDir); err != nil {
		return err
	}
	m, err := generateMaterial(o)
	if err != nil {
		return err
	}
	enrollOut, err := persistInit(o, passphrase, m)
	if err != nil {
		return err
	}

	// Wipe generated material that the user did not ask to keep.
	for i := range m.caKey {
		m.caKey[i] = 0
	}

	caPEM := pemEncodeDER(m.caCert.Raw)
	fmt.Fprintf(out, "initialized %s\n\n", o.DataDir)
	fmt.Fprintf(out, "enrollment file: %s\n", enrollOut)
	fmt.Fprintf(out, "the enrollment file is ENCRYPTED with your connection passphrase; "+
		"move it through any channel, but keep the passphrase off that channel\n\n")
	fmt.Fprintf(out, "CA fingerprint:     %s\n", FingerprintHex(caPEM))
	fmt.Fprintf(out, "Noise fingerprint:  %s\n", FingerprintHex(m.noisePriv.PublicKey().Bytes()))
	fmt.Fprintf(out, "verify these on the client during `vpsctl setup` (H3): "+
		"the AEAD tag proves the file was not altered, the fingerprints remain a second check\n")
	return nil
}

func groupPassphrase(p string) string {
	var b strings.Builder
	for i, r := range p {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// LoadServerNoisePriv returns the server Noise static private key (32 bytes).
func LoadServerNoisePriv(dataDir string) (*ecdh.PrivateKey, error) {
	b, err := os.ReadFile(filepath.Join(dataDir, "keys", "noise.key"))
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("noise.key corrupt")
	}
	return ecdh.X25519().NewPrivateKey(b)
}
