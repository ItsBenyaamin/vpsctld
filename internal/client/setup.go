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
	EnrollPath  string // empty → prompt
	Fingerprint string // non-empty → assert against CA or Noise fingerprint instead of prompting
	Add         bool   // enroll into an existing vault
	Connect     string // "domain"/"ip"/"" — pins the address used for enrollment and stored on the profile
	DeviceName  string // empty → prompt
	Stdin       io.Reader
	Stdout      io.Writer
}

// Setup runs first-run (or --add) enrollment: enroll file → H3 fingerprint
// check → connection passphrase → device name → vault password → CSR
// enrollment over any protocol → profile stored 0600 (spec §5.3, §6.2).
func Setup(o SetupOpts) error {
	out := o.Stdout
	if out == nil {
		out = os.Stdout
	}
	p := NewPrompter(o.Stdin, out)
	path, err := VaultPath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil && !o.Add {
		return errors.New("vault already exists — use setup --add")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	} else if o.Add && os.IsNotExist(err) {
		return errors.New("no vault — run vpsctl setup first")
	}

	enrollPath := o.EnrollPath
	if enrollPath == "" {
		if enrollPath, err = p.Line("enrollment file path: "); err != nil {
			return err
		}
	}
	e, err := pki.ReadEnrollFile(enrollPath)
	if err != nil {
		return err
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
			return err
		}
	}
	eph := vault.Profile{Host: e.Host, IP: e.IP, ReverseProxy: e.ReverseProxy, Port: e.Port, Connect: connect}
	targets := dialTargets(eph, connect)
	if len(targets) > 0 {
		fmt.Fprintf(out, "enrolling via:      %s:%d", targets[0], dialPort(eph, targets[0]))
		if len(targets) > 1 {
			fmt.Fprintf(out, " (fallback %s:%d)", targets[1], dialPort(eph, targets[1]))
		}
		fmt.Fprintln(out)
	}
	if fp := strings.ToLower(strings.TrimSpace(o.Fingerprint)); fp != "" {
		if fp != caFP && fp != noiseFP {
			return errors.New("fingerprint does not match — expected the SHA-256 shown by vpsctld init")
		}
	} else {
		ok, err := p.Confirm("fingerprints match the server's vpsctld init output? [y/N] ")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("fingerprint not confirmed — compare with the server's vpsctld init output")
		}
	}

	connPass, err := p.Secret("connection passphrase: ")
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
	if len(targets) > 0 {
		fmt.Fprintf(out, "contacting %s:%d…\n", targets[0], dialPort(eph, targets[0]))
	}

	profile, err := EnrollProfile(e, connPass, deviceName, connect)
	if err != nil {
		return err
	}

	// Vault: fresh password twice on create, existing password on --add.
	var store *vault.Store
	if o.Add {
		store, err = OpenVault(p)
		if err != nil {
			return err
		}
		defer store.Close()
		if _, _, findErr := FindProfile(store.Data(), deviceName); findErr == nil {
			return fmt.Errorf("profile %q already exists — pick another device name", deviceName)
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		vp1, err := p.Secret("vault password: ")
		if err != nil {
			return err
		}
		vp2, err := p.Secret("confirm vault password: ")
		if err != nil {
			return err
		}
		if vp1 != vp2 {
			return errors.New("passphrases do not match")
		}
		store, err = vault.Create(path, vp1)
		if err != nil {
			return err
		}
		defer store.Close()
	}

	store.Data().Profiles = append(store.Data().Profiles, profile)
	if store.Data().Settings.DefaultProfile == "" {
		store.Data().Settings.DefaultProfile = deviceName
	}
	return store.Save()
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
	certPEM, err := Enroll(context.Background(), e, connect, verifier, deviceName, csrPEM, noisePriv.Bytes())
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
		UDPPort:          e.UDPPort,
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
