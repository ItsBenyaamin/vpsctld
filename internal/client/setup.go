package client

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/vault"
)

// buildCSR creates a self-signed PKCS#10 for an existing device key (spec
// §5.3) — used by both first-run setup and H5 certificate renewal.
func buildCSR(priv ed25519.PrivateKey, name string) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: name},
	}, priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// renewCSR is buildCSR from a stored PKCS#8 device key (PEM).
func renewCSR(keyPEM []byte, name string) ([]byte, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("device key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("device key is not ed25519")
	}
	return buildCSR(priv, name)
}

func pemEncodePKCS8(priv ed25519.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func certSerialHex(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", errors.New("enrollment returned an invalid certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("enrollment returned an invalid certificate: %w", err)
	}
	return fmt.Sprintf("%032x", c.SerialNumber), nil
}

// SetupOpts configures Setup (spec §6.2, H3 fingerprint verification).
type SetupOpts struct {
	EnrollPath       string // empty → prompt
	Fingerprint      string // expected CA fingerprint; requires NoiseFingerprint
	NoiseFingerprint string // expected Noise fingerprint; requires Fingerprint
	Add              bool   // enroll into an existing vault
	Connect          string // "domain"/"ip"/"" — pins the address used for enrollment and stored on the profile
	DialHost         string // dial this address for enrollment and store it on the profile
	DeviceName       string // empty → prompt
	Stdin            io.Reader
	Stdout           io.Writer
}

// Setup runs first-run (or --add) enrollment: enroll file (decrypted with
// the connection passphrase) → H3 fingerprint check → device name → vault
// password → CSR enrollment over any protocol → profile stored 0600
// (spec §5.3, §6.2).
func Setup(o SetupOpts) error {
	out := o.Stdout
	if out == nil {
		out = os.Stdout
	}
	p := NewPrompter(o.Stdin, out)
	// Normalize a pasted URL to its host at the input boundary, so the value
	// dialed now and stored on the profile is never a URL. A stored value is
	// never reinterpreted — setup only writes what the operator gave it.
	dialHost, err := NormalizeDialHost(o.DialHost)
	if err != nil {
		return err
	}
	if err := ValidateDialHost(dialHost); err != nil {
		return err
	}
	o.DialHost = dialHost
	path, err := setupVaultPath(o)
	if err != nil {
		return err
	}
	plan, err := setupTarget(o, p, out)
	if err != nil {
		return err
	}
	deviceName := o.DeviceName
	if deviceName == "" {
		if deviceName, err = p.Line("device name: "); err != nil {
			return err
		}
	}
	if strings.TrimSpace(deviceName) == "" {
		return errors.New("device name required")
	}

	// Enrollment blocks for up to enrollTimeout; say what it is doing so a
	// slow or unreachable server does not read like a swallowed device name.
	if len(plan.eph.Targets) > 0 {
		fmt.Fprintf(out, "contacting %s:%d…\n", plan.eph.Targets[0], dialPort(plan.eph.Profile, plan.eph.Targets[0]))
	}

	profile, err := EnrollProfile(plan.e, plan.connPass, deviceName, plan.connect)
	if err != nil {
		return err
	}
	// --dial-host is operator intent, not a one-off: keep it on the stored
	// profile so later commands reach the same origin. The enrollment dial
	// above already used it (setupTarget put it on the ephemeral profile).
	profile.DialHostOverride = o.DialHost
	store, err := setupStore(o, p, path, deviceName)
	if err != nil {
		return err
	}
	defer store.Close()

	store.Data().Profiles = append(store.Data().Profiles, profile)
	if store.Data().Settings.DefaultProfile == "" {
		store.Data().Settings.DefaultProfile = deviceName
	}
	return store.Save()
}

// setupVaultPath validates the vault location against --add.
func setupVaultPath(o SetupOpts) (string, error) {
	path, err := VaultPath()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); err == nil && !o.Add {
		return "", errors.New("vault already exists — use setup --add")
	} else if err != nil && !os.IsNotExist(err) {
		return "", err
	} else if o.Add && os.IsNotExist(err) {
		return "", errors.New("no vault — run vpsctl setup first")
	}
	return path, nil
}

type setupEndpoint struct {
	Profile vault.Profile
	Targets []string
}

// setupPlan is what setupTarget resolves: the decrypted enroll file, the
// passphrase that decrypted it (and therefore authenticates enrollment), the
// address to dial, and the resolved endpoints.
type setupPlan struct {
	e        *pki.EnrollFile
	connPass string
	connect  string
	eph      setupEndpoint
}

// setupTarget asks for the enroll file and its passphrase (the same secret
// is the connection passphrase), decrypts the file, confirms its
// fingerprints, and resolves which enrolled address setup will dial.
func setupTarget(o SetupOpts, p *Prompter, out io.Writer) (setupPlan, error) {
	enrollPath := o.EnrollPath
	if enrollPath == "" {
		var err error
		if enrollPath, err = p.Line("enrollment file path: "); err != nil {
			return setupPlan{}, err
		}
	}
	// The passphrase decrypts the file and then authenticates: one secret,
	// one prompt. A wrong passphrase surfaces here as a local decrypt error.
	connPass, err := p.Secret("connection passphrase (decrypts the enrollment file): ")
	if err != nil {
		return setupPlan{}, err
	}
	e, err := pki.ReadEnrollFile(enrollPath, connPass)
	if err != nil {
		return setupPlan{}, err
	}
	caFP := pki.FingerprintHex(e.ServerVerifyCA)
	noiseFP := pki.FingerprintHex(e.ServerNoisePub)
	fmt.Fprintf(out, "CA fingerprint:     %s\n", caFP)
	fmt.Fprintf(out, "Noise fingerprint:  %s\n", noiseFP)
	// Show the address we are about to dial BEFORE asking for secrets: a
	// wrong or unreachable target is the single most common setup failure,
	// and it is silent without this line (design review 2026-10-11).
	// Both addresses present and no --connect pin: assume nothing, ask the
	// operator which one to dial. The enroll file's own ordering is a guess
	// (reverse-proxy → domain first), and a domain that resolves elsewhere
	// fails as an identity error and never falls back to the IP.
	connect := o.Connect
	if connect == "" && e.Host != "" && e.IP != "" && e.Host != e.IP {
		if connect, err = askDialAddress(p, out, e.Host, e.IP); err != nil {
			return setupPlan{}, err
		}
	}
	eph := setupEndpoint{Profile: vault.Profile{
		Host: e.Host, IP: e.IP, ReverseProxy: e.ReverseProxy, Port: e.Port, Connect: connect,
		DialHostOverride: o.DialHost, // profile-level DNS-spoof pin, stored with the profile
	}}
	eph.Targets = dialTargets(eph.Profile, connect)
	if len(eph.Targets) > 0 {
		fmt.Fprintf(out, "enrolling via:      %s:%d", eph.Targets[0], dialPort(eph.Profile, eph.Targets[0]))
		if len(eph.Targets) > 1 {
			fmt.Fprintf(out, " (fallback %s:%d)", eph.Targets[1], dialPort(eph.Profile, eph.Targets[1]))
		}
		fmt.Fprintln(out)
	}
	caWant := strings.ToLower(strings.TrimSpace(o.Fingerprint))
	noiseWant := strings.ToLower(strings.TrimSpace(o.NoiseFingerprint))
	if caWant != "" || noiseWant != "" {
		if caWant == "" || noiseWant == "" {
			return setupPlan{}, errors.New("both --fingerprint (CA) and --noise-fingerprint are required")
		}
		if caWant != caFP || noiseWant != noiseFP {
			return setupPlan{}, errors.New("fingerprint does not match — expected both SHA-256 values shown by vpsctld init")
		}
	} else {
		ok, err := p.Confirm("fingerprints match the server's vpsctld init output? [y/N] ")
		if err != nil {
			return setupPlan{}, err
		}
		if !ok {
			return setupPlan{}, errors.New("fingerprint not confirmed — compare with the server's vpsctld init output")
		}
	}
	return setupPlan{e: e, connPass: connPass, connect: connect, eph: eph}, nil
}

// setupStore opens the existing vault for --add or creates a fresh one.
func setupStore(o SetupOpts, p *Prompter, path, deviceName string) (*vault.Store, error) {
	if o.Add {
		store, err := OpenVault(p)
		if err != nil {
			return nil, err
		}
		if _, _, findErr := FindProfile(store.Data(), deviceName); findErr == nil {
			store.Close()
			return nil, fmt.Errorf("profile %q already exists — pick another device name", deviceName)
		}
		return store, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	vp1, err := p.Secret("vault password: ")
	if err != nil {
		return nil, err
	}
	vp2, err := p.Secret("confirm vault password: ")
	if err != nil {
		return nil, err
	}
	if vp1 != vp2 {
		return nil, errors.New("passphrases do not match")
	}
	return vault.Create(path, vp1)
}

// askDialAddress asks the operator which of the two enrolled addresses to
// dial during setup, looping until they answer d/domain or i/ip. Used only
// when the enroll file carries BOTH a domain and a distinct IP.
func askDialAddress(p *Prompter, out io.Writer, host, ip string) (string, error) {
	fmt.Fprintf(out, "the server is enrolled at %s and at %s\n", host, ip)
	for {
		ans, err := p.Line("which address should setup dial? [d]omain / [i]p: ")
		if err != nil {
			return "", err
		}
		switch strings.ToLower(strings.TrimSpace(ans)) {
		case "d", "domain":
			return "domain", nil
		case "i", "ip":
			return "ip", nil
		}
		fmt.Fprintln(out, "please answer d (domain) or i (ip)")
	}
}

// EnrollProfile runs the CSR enrollment core (keys → CSR → server enroll →
// serial) and returns the ready-to-store profile. Shared by `vpsctl setup`
// and the TUI enrollment wizard (plan T20) — the private key never leaves
// this machine (spec §5.3).
func EnrollProfile(e *pki.EnrollFile, connPass, deviceName, connect string) (vault.Profile, error) {
	_, devPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return vault.Profile{}, err
	}
	noisePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return vault.Profile{}, err
	}
	csrPEM, err := buildCSR(devPriv, deviceName)
	if err != nil {
		return vault.Profile{}, err
	}
	verifier := auth.KDF(connPass, e.Salt)
	certPEM, err := Enroll(context.Background(), EnrollOptions{
		Enroll:     e,
		Connect:    connect,
		Verifier:   verifier,
		DeviceName: deviceName,
		CSR:        csrPEM,
		NoisePriv:  noisePriv.Bytes(),
	})
	if err != nil {
		return vault.Profile{}, err
	}
	serial, err := certSerialHex(certPEM)
	if err != nil {
		return vault.Profile{}, err
	}
	return vault.Profile{
		ID:               deviceName,
		Name:             deviceName,
		Host:             e.Host,
		IP:               e.IP,
		ReverseProxy:     e.ReverseProxy,
		WSPath:           e.EffectiveWSPath(),
		Connect:          connect,
		Port:             e.Port,
		ServerVerifyCA:   e.ServerVerifyCA,
		DeviceKey:        pemEncodePKCS8(devPriv),
		DeviceCert:       certPEM,
		NoiseClientPriv:  noisePriv.Bytes(),
		NoiseServerPub:   e.ServerNoisePub,
		Passphrase:       []byte(connPass),
		Salt:             e.Salt,
		AuthorizedSerial: serial,
		UpdatedAt:        time.Now().UTC(),
	}, nil
}
