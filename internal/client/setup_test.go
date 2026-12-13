package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/config"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/server"
	"vpscontroller/internal/vault"
)

// fixturePass satisfies the ≥16-char passphrase policy.
const fixturePass = "correct horse battery staple"

// setupFixture is a live enrollment server + its public enroll file, with
// the file's ports rewritten to the ephemeral listener (tests).
type setupFixture struct {
	dir      string
	enroll   string
	verifier []byte
	port     int
}

func startSetupFixture(t *testing.T) *setupFixture {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "client.enroll")
	if err := pki.Init(pki.InitOptions{
		DataDir: dir, Host: "127.0.0.1", Passphrase: fixturePass, EnrollOut: p, Out: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
	verifier, err := config.LoadVerifier(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	core := server.NewCore(cfg, verifier, dir)
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := core.ListenMux(ctx, dir, "127.0.0.1", 0)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	e, err := pki.ReadEnrollFile(p, fixturePass)
	if err != nil {
		t.Fatal(err)
	}
	e.Port = port
	if err := pki.WriteEnrollFile(p, *e, fixturePass); err != nil {
		t.Fatal(err)
	}
	return &setupFixture{dir: dir, enroll: p, verifier: verifier, port: port}
}

// useTempConfigDir points the vault location at a scratch dir.
func useTempConfigDir(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	old := userConfigDir
	userConfigDir = func() (string, error) { return d, nil }
	t.Cleanup(func() { userConfigDir = old })
}

func testVaultPath(t *testing.T) string {
	t.Helper()
	p, err := VaultPath()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// setupOnce runs the full interactive setup over a scripted stdin.
func setupOnce(t *testing.T, fx *setupFixture, name, vaultPW string) {
	t.Helper()
	in := strings.NewReader(fx.enroll + "\n" + fixturePass + "\ny\n" + name + "\n" + vaultPW + "\n" + vaultPW + "\n")
	if err := Setup(SetupOpts{Stdin: in, Stdout: io.Discard}); err != nil {
		t.Fatalf("setup %s: %v", name, err)
	}
}

// TestSetupHappyPath (test 1): vault 0600, reopens with the chosen
// password, profile carries the enroll file's host/port + a signed cert.
func TestSetupHappyPath(t *testing.T) {
	fx := startSetupFixture(t)
	useTempConfigDir(t)
	in := strings.NewReader(fx.enroll + "\n" + fixturePass + "\ny\ndev1\nvault pass one\nvault pass one\n")
	var out bytes.Buffer
	if err := Setup(SetupOpts{Stdin: in, Stdout: &out}); err != nil {
		t.Fatalf("setup: %v", err)
	}
	vp := testVaultPath(t)
	st, err := os.Stat(vp)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("vault perms = %o, want 0600", st.Mode().Perm())
	}
	s, err := vault.Open(vp, "vault pass one")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	profs := s.Data().Profiles
	if len(profs) != 1 {
		t.Fatalf("profiles = %d, want 1", len(profs))
	}
	if profs[0].Host != "127.0.0.1" || profs[0].Port != fx.port || len(profs[0].DeviceCert) == 0 || profs[0].Name != "dev1" {
		t.Errorf("profile = %+v", profs[0])
	}
	if !strings.Contains(out.String(), "CA fingerprint") || !strings.Contains(out.String(), "Noise fingerprint") {
		t.Errorf("setup output missing fingerprints:\n%s", out.String())
	}
}

// The enroll file's Protocol is stored on the profile verbatim (the
// bootstrap enrollment dial itself is the exception — it still walks
// tcp/wsn regardless), so later dials honor the mandate via PinnedProto.
func TestSetupStoresEnrollProtocol(t *testing.T) {
	fx := startSetupFixture(t)
	useTempConfigDir(t)
	e, err := pki.ReadEnrollFile(fx.enroll, fixturePass)
	if err != nil {
		t.Fatal(err)
	}
	e.Protocol = "wsn"
	if err := pki.WriteEnrollFile(fx.enroll, *e, fixturePass); err != nil {
		t.Fatal(err)
	}
	setupOnce(t, fx, "dev1", "vault pass")
	s, err := vault.Open(testVaultPath(t), "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := s.Data().Profiles[0]
	if p.Protocol != "wsn" || p.PinnedProto() != "wsn" {
		t.Fatalf("profile protocol = %q (pinned %q), want wsn", p.Protocol, p.PinnedProto())
	}
	// A CLI DialProto override still wins over the stored mandate.
	p.DialProto = "tcp"
	if p.PinnedProto() != "tcp" {
		t.Fatalf("PinnedProto with DialProto = %q, want tcp", p.PinnedProto())
	}
}

// TestSetupWrongPassphrase (test 2): the enrollment file cannot be
// decrypted with a wrong passphrase, so setup fails locally and no vault is
// written.
func TestSetupWrongPassphrase(t *testing.T) {
	fx := startSetupFixture(t)
	useTempConfigDir(t)
	in := strings.NewReader(fx.enroll + "\nwrong wrong wrong wrong\n")
	err := Setup(SetupOpts{Stdin: in, Stdout: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "cannot decrypt client.enroll") {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := os.Stat(testVaultPath(t)); !os.IsNotExist(statErr) {
		t.Fatalf("vault must not be written on decrypt failure: %v", statErr)
	}
}

// TestSetupMissingEnrollFile (test 3): error carries the exact path.
func TestSetupMissingEnrollFile(t *testing.T) {
	useTempConfigDir(t)
	missing := filepath.Join(t.TempDir(), "nope.enroll")
	in := strings.NewReader(missing + "\n" + fixturePass + "\n")
	err := Setup(SetupOpts{Stdin: in, Stdout: io.Discard})
	if err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("err = %v, want exact path", err)
	}
}

// TestSetupAddWrongVaultPassword (test 4): --add against an
// existing vault with the wrong unlock password → "wrong password", data
// untouched.
func TestSetupAddWrongVaultPassword(t *testing.T) {
	fx := startSetupFixture(t)
	useTempConfigDir(t)
	setupOnce(t, fx, "dev1", "right vault pass")
	in := strings.NewReader(fx.enroll + "\n" + fixturePass + "\ny\ndev2\nnot the vault pass\n")
	err := Setup(SetupOpts{Add: true, Stdin: in, Stdout: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "wrong password") {
		t.Fatalf("err = %v", err)
	}
	s, err := vault.Open(testVaultPath(t), "right vault pass")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n := len(s.Data().Profiles); n != 1 {
		t.Fatalf("profiles after failed add = %d, want 1", n)
	}
}

// TestSetupAddSecondProfile (test 5): --add appends; the first
// profile is preserved.
func TestSetupAddSecondProfile(t *testing.T) {
	fx := startSetupFixture(t)
	useTempConfigDir(t)
	setupOnce(t, fx, "dev1", "vault pass")
	in := strings.NewReader(fx.enroll + "\n" + fixturePass + "\ny\ndev2\nvault pass\n")
	if err := Setup(SetupOpts{Add: true, Stdin: in, Stdout: io.Discard}); err != nil {
		t.Fatalf("add: %v", err)
	}
	s, err := vault.Open(testVaultPath(t), "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	names := []string{s.Data().Profiles[0].Name, s.Data().Profiles[1].Name}
	if len(s.Data().Profiles) != 2 || names[0] != "dev1" || names[1] != "dev2" {
		t.Fatalf("profiles = %v", names)
	}
}

// TestSetupGroupReadableVault (test 6): Open refuses the vault
// before any KDF work (exact wording).
func TestSetupGroupReadableVault(t *testing.T) {
	fx := startSetupFixture(t)
	useTempConfigDir(t)
	setupOnce(t, fx, "dev1", "vault pass")
	vp := testVaultPath(t)
	if err := os.Chmod(vp, 0o644); err != nil {
		t.Fatal(err)
	}
	in := strings.NewReader(fx.enroll + "\n" + fixturePass + "\ny\ndev2\nvault pass\n")
	err := Setup(SetupOpts{Add: true, Stdin: in, Stdout: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "vault permissions too open — run chmod 600 "+fmt.Sprintf("%q", vp)) {
		t.Fatalf("err = %v, want chmod 600 wording with %s", err, vp)
	}
}

// TestRenewCertRoundTrip (/ — renew subcommand check):
// the client re-signs its own cert over an authenticated session; the serial
// (and therefore the allowlist entry) is unchanged and sessions still work.
func TestRenewCertRoundTrip(t *testing.T) {
	fx := startSetupFixture(t)
	useTempConfigDir(t)
	setupOnce(t, fx, "dev1", "vault pass")
	s, err := vault.Open(testVaultPath(t), "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	p := s.Data().Profiles[0]
	s.Close()
	verifier := auth.KDF(string(p.Passphrase), p.Salt)
	old := p.DeviceCert

	ctx := context.Background()
	newCert, err := RenewCert(ctx, p, verifier)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	// Renewal keeps serial + key and only refreshes validity — a
	// same-second renew legitimately returns identical bytes.
	oldCert, err := x509.ParseCertificate(mustPEM(t, old, "CERTIFICATE"))
	if err != nil {
		t.Fatal(err)
	}
	newX, err := x509.ParseCertificate(mustPEM(t, newCert, "CERTIFICATE"))
	if err != nil {
		t.Fatal(err)
	}
	if oldCert.SerialNumber.Cmp(newX.SerialNumber) != 0 {
		t.Fatalf("serial changed: %s → %s", oldCert.SerialNumber, newX.SerialNumber)
	}
	cfg, err := config.Load(fx.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Authorized) != 1 || cfg.Authorized[0].Serial != fmt.Sprintf("%032x", newX.SerialNumber) {
		t.Fatalf("allowlist after renew = %+v", cfg.Authorized)
	}
	p.DeviceCert = newCert
	code, err := RunOnce(ctx, p, verifier, "echo ok", io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("run after renew: code=%d err=%v", code, err)
	}
}

// startDualFixture is startSetupFixture with BOTH a domain and a distinct
// IP enrolled (reverse-proxied), the case that triggers the dial-address
// prompt. The listener stays on 127.0.0.1 and the enroll ports are rewritten
// to it; "localhost" resolves there too, so either choice can connect.
func startDualFixture(t *testing.T, reverseProxy bool) *setupFixture {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "client.enroll")
	if err := pki.Init(pki.InitOptions{
		DataDir: dir, Host: "localhost", IP: "127.0.0.1", ReverseProxy: reverseProxy,
		Passphrase: fixturePass, EnrollOut: p, Out: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
	verifier, err := config.LoadVerifier(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	core := server.NewCore(cfg, verifier, dir)
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := core.ListenMux(ctx, dir, "127.0.0.1", 0)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	e, err := pki.ReadEnrollFile(p, fixturePass)
	if err != nil {
		t.Fatal(err)
	}
	e.Port = port
	if err := pki.WriteEnrollFile(p, *e, fixturePass); err != nil {
		t.Fatal(err)
	}
	return &setupFixture{dir: dir, enroll: p, verifier: verifier, port: port}
}

// TestSetupDialAddressPrompt: an enroll file with both addresses asks which
// one to dial; an invalid answer loops; the pick drives the dial order (the
// "enrolling via" line) and enrollment succeeds over it.
func TestSetupDialAddressPrompt(t *testing.T) {
	fx := startDualFixture(t, true)
	useTempConfigDir(t)
	// "x" is not a valid answer — must loop before "i" is accepted.
	in := strings.NewReader(fx.enroll + "\n" + fixturePass + "\nx\ni\ny\ndev1\nvault pass one\nvault pass one\n")
	var out bytes.Buffer
	if err := Setup(SetupOpts{Stdin: in, Stdout: &out}); err != nil {
		t.Fatalf("setup: %v\n%s", err, out.String())
	}
	o := out.String()
	if !strings.Contains(o, "which address should setup dial?") {
		t.Errorf("missing dial prompt:\n%s", o)
	}
	if !strings.Contains(o, "please answer d (domain) or i (ip)") {
		t.Errorf("invalid answer must loop:\n%s", o)
	}
	if !strings.Contains(o, "enrolling via:      127.0.0.1:") {
		t.Errorf("picking ip must dial the IP first:\n%s", o)
	}
	s, err := vault.Open(testVaultPath(t), "vault pass one")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	if len(s.Data().Profiles) != 1 {
		t.Fatalf("profiles = %d, want 1", len(s.Data().Profiles))
	}
}

// TestSetupConnectSkipsPrompt: --connect suppresses the dial-address
// question entirely — no extra line of stdin needed.
func TestSetupConnectSkipsPrompt(t *testing.T) {
	fx := startDualFixture(t, true)
	useTempConfigDir(t)
	in := strings.NewReader(fx.enroll + "\n" + fixturePass + "\ny\ndev1\nvault pass one\nvault pass one\n")
	var out bytes.Buffer
	if err := Setup(SetupOpts{Connect: "ip", Stdin: in, Stdout: &out}); err != nil {
		t.Fatalf("setup: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "which address should setup dial?") {
		t.Errorf("--connect must skip the prompt:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "enrolling via:      127.0.0.1:") {
		t.Errorf("--connect ip must dial the IP first:\n%s", out.String())
	}
}

// TestSetupSingleAddressNoPrompt: a host-only enroll file (the common
// direct-dial case) never asks — there is nothing to choose.
func TestSetupSingleAddressNoPrompt(t *testing.T) {
	fx := startSetupFixture(t)
	useTempConfigDir(t)
	setupOnce(t, fx, "dev1", "vault pass")
}

// TestSetupEnrollmentTimesOut: a server that accepts TCP and then goes
// silent (or a blackholed address) must fail setup with a timeout error,
// not hang forever after the device-name prompt — enrollment is the only
// client path that had no deadline anywhere.
func TestSetupEnrollmentTimesOut(t *testing.T) {
	old := enrollTimeout
	enrollTimeout = 300 * time.Millisecond
	t.Cleanup(func() { enrollTimeout = old })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			// Hold the connection open and never answer — the wedge.
			defer c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	dir := t.TempDir()
	// A real CA so the failure under test is the silent dial, not CA parsing.
	if err := pki.Init(pki.InitOptions{
		DataDir: dir, Host: "127.0.0.1", Passphrase: fixturePass,
		EnrollOut: filepath.Join(dir, "skip.enroll"), Out: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "keys", "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "client.enroll")
	if err := pki.WriteEnrollFile(p, pki.EnrollFile{
		Version: 1, Host: "127.0.0.1", Port: port,
		ServerNoisePub: make([]byte, 32), ServerVerifyCA: caPEM, Salt: make([]byte, 32),
	}, fixturePass); err != nil {
		t.Fatal(err)
	}
	useTempConfigDir(t)

	in := strings.NewReader(p + "\n" + fixturePass + "\ny\ndev1\n")
	start := time.Now()
	err = Setup(SetupOpts{Stdin: in, Stdout: io.Discard})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("setup against a silent server must fail")
	}
	if !strings.Contains(err.Error(), "cannot reach server at 127.0.0.1:") {
		t.Errorf("timeout error must name the address, got: %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("setup hung for %s — enrollment has no deadline", elapsed)
	}
	if _, statErr := os.Stat(testVaultPath(t)); !os.IsNotExist(statErr) {
		t.Fatalf("vault must not be written on timeout: %v", statErr)
	}
}

// TestSetupPrintsProxiedDomainPort: the port shown in setup's "enrolling
// via" / "contacting" lines is derived per address — a reverse-proxied
// domain prints 443 (the proxy's port), the IP fallback prints the app
// port. The lines are printed before the dial, so a dead target still
// proves what would have been dialed.
func TestSetupPrintsProxiedDomainPort(t *testing.T) {
	old := enrollTimeout
	enrollTimeout = 500 * time.Millisecond
	t.Cleanup(func() { enrollTimeout = old })

	dir := t.TempDir()
	p := filepath.Join(dir, "client.enroll")
	// Nothing listens on localhost:443 or :1 — both dials fail fast (or,
	// on a firewalled box, at worst the shrunken deadline).
	if err := pki.Init(pki.InitOptions{
		DataDir: dir, Host: "localhost", IP: "127.0.0.1", ReverseProxy: true, Port: 1,
		Passphrase: fixturePass, EnrollOut: p, Out: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
	useTempConfigDir(t)
	in := strings.NewReader(p + "\n" + fixturePass + "\ny\ndev1\n")
	var out bytes.Buffer
	err := Setup(SetupOpts{Connect: "domain", Stdin: in, Stdout: &out})
	if err == nil {
		t.Fatal("setup against a dead target must fail")
	}
	o := out.String()
	if !strings.Contains(o, "enrolling via:      localhost:443") {
		t.Errorf("proxied domain must print the derived 443:\n%s", o)
	}
	if !strings.Contains(o, " (fallback 127.0.0.1:1)") {
		t.Errorf("IP fallback must print the app port:\n%s", o)
	}
	if !strings.Contains(o, "contacting localhost:443") {
		t.Errorf("contacting line must agree with the derived port:\n%s", o)
	}
}

func mustPEM(t *testing.T, pemBytes []byte, blockType string) []byte {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != blockType {
		t.Fatalf("expected %s PEM block", blockType)
	}
	return block.Bytes
}

// TestRenewCSRUsesExistingKey: the renewal CSR must carry the SAME device
// key (no key regeneration — keeps serial + pubkey).
func TestRenewCSRUsesExistingKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, priv)})
	csrPEM, err := renewCSR(keyPEM, "dev1")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !priv.Public().(ed25519.PublicKey).Equal(csr.PublicKey) {
		t.Fatal("renewal CSR pubkey differs from the stored device key")
	}
}

func pkcs8(t *testing.T, priv ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
