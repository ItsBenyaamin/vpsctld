package pki

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpscontroller/internal/config"
)

func TestInitCreatesTrustStoreWithoutClientKeys(t *testing.T) {
	dir := t.TempDir()
	if err := Init(InitOptions{DataDir: dir, Host: "vps.example.com", Port: 443,
		Passphrase: "correct horse battery", EnrollOut: filepath.Join(dir, "client.enroll")}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"config.json", "client.enroll",
		"keys/ca.crt", "keys/ca.key", "keys/server.crt", "keys/server.key",
		"keys/noise.key", "keys/verifier"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}
	for _, f := range []string{"master.key", "secret.enc", "keys/client.crt", "keys/client.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Fatalf("%s must never exist", f)
		}
	}
	st, _ := os.Stat(dir)
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("dataDir perm %o, want 0700", st.Mode().Perm())
	}
	st, _ = os.Stat(filepath.Join(dir, "keys", "ca.key"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("perm %o", st.Mode().Perm())
	}
}

func TestInitOutputContainsFingerprints(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := Init(InitOptions{DataDir: dir, Host: "h", Port: 443,
		Passphrase: "correct horse battery", GenPassphrase: true, Out: &out}); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "CA fingerprint:") || !strings.Contains(s, "Noise fingerprint:") {
		t.Fatalf("missing fingerprints in output:\n%s", s)
	}
	if !strings.Contains(s, "ENCRYPTED") {
		t.Fatalf("missing encryption warning:\n%s", s)
	}
}

func TestInitEnrollFilePort(t *testing.T) {
	dir := t.TempDir()
	if err := Init(InitOptions{DataDir: dir, Host: "h", Port: 8443,
		Passphrase: "correct horse battery", EnrollOut: filepath.Join(dir, "client.enroll")}); err != nil {
		t.Fatal(err)
	}
	e, err := ReadEnrollFile(filepath.Join(dir, "client.enroll"), "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if e.Port != 8443 {
		t.Fatalf("port: tcp=%d, want 8443", e.Port)
	}
	if e.Protocol != "" {
		t.Fatalf("default protocol %q, want \"\" (all five, auto-ladder)", e.Protocol)
	}
	if len(e.ServerNoisePub) != 32 || len(e.Salt) != 32 || !bytes.Contains(e.ServerVerifyCA, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("enroll file incomplete: %+v", e)
	}
}

func TestInitRejectsShortPassphrase(t *testing.T) {
	err := Init(InitOptions{DataDir: t.TempDir(), Host: "h", Port: 443, Passphrase: "short"})
	if err == nil || !strings.Contains(err.Error(), "passphrase too short — minimum 16 characters") {
		t.Fatalf("got %v", err)
	}
}

func TestInitRefusesOverwriteWithoutForce(t *testing.T) {
	dir := t.TempDir()
	opts := InitOptions{DataDir: dir, Host: "h", Port: 443, Passphrase: "correct horse battery"}
	if err := Init(opts); err != nil {
		t.Fatal(err)
	}
	err := Init(opts)
	if err == nil || err.Error() != "already initialized — use --force to overwrite" {
		t.Fatalf("got %v", err)
	}
	opts.Force = true
	if err := Init(opts); err != nil {
		t.Fatalf("--force failed: %v", err)
	}
}

func TestPassphraseNeverWrittenToDisk(t *testing.T) {
	dir, pw := t.TempDir(), "correct horse battery staple"
	if err := Init(InitOptions{DataDir: dir, Host: "h", Port: 443, Passphrase: pw,
		EnrollOut: filepath.Join(dir, "client.enroll")}); err != nil {
		t.Fatal(err)
	}
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(path)
		if bytes.Contains(b, []byte(pw)) {
			t.Errorf("passphrase plaintext in %s", path)
		}
		return nil
	})
	v, _ := os.ReadFile(filepath.Join(dir, "keys", "verifier"))
	if len(v) != 32 || bytes.Equal(v, []byte(pw)) {
		t.Fatalf("verifier len %d", len(v))
	}
}

func TestSignCSRProducesVerifiableClientCert(t *testing.T) {
	dir := t.TempDir()
	if err := Init(InitOptions{DataDir: dir, Host: "h", Port: 443, Passphrase: "correct horse battery",
		EnrollOut: filepath.Join(dir, "client.enroll")}); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := x509.CertificateRequest{Subject: pkix.Name{CommonName: "laptop"}}
	der, _ := x509.CreateCertificateRequest(rand.Reader, &tmpl, priv)
	certPEM, serial, err := SignCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), "laptop", dir)
	if err != nil {
		t.Fatal(err)
	}
	if serial == "" {
		t.Fatal("empty serial")
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := os.ReadFile(filepath.Join(dir, "keys", "ca.crt"))
	caBlock, _ := pem.Decode(caPEM)
	caCert, _ := x509.ParseCertificate(caBlock.Bytes)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("missing ClientAuth EKU")
	}
	if time.Until(cert.NotAfter) > 366*24*time.Hour {
		t.Fatal("client cert lifetime > 1y")
	}
	if cert.Subject.CommonName != "laptop" {
		t.Fatalf("CN %q", cert.Subject.CommonName)
	}
}

func TestSignCSRRejectsNonEd25519(t *testing.T) {
	dir := t.TempDir()
	if err := Init(InitOptions{DataDir: dir, Host: "h", Port: 443, Passphrase: "correct horse battery"}); err != nil {
		t.Fatal(err)
	}
	// Build an RSA CSR — rejected.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}
	der, _ := x509.CreateCertificateRequest(rand.Reader, &tmpl, key)
	_, _, err = SignCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), "x", dir)
	if err == nil || err.Error() != "csr key must be ed25519" {
		t.Fatalf("got %v", err)
	}
}

func TestEnrollFileVersionReject(t *testing.T) {
	const pass = "correct horse battery staple"
	p := filepath.Join(t.TempDir(), "e.json")
	if err := WriteEnrollFile(p, EnrollFile{Version: 99}, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEnrollFile(p, pass); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("got %v", err)
	}
	if err := WriteEnrollFile(p, EnrollFile{Version: 1, Host: "h"}, pass); err != nil {
		t.Fatal(err)
	}
	e, err := ReadEnrollFile(p, pass)
	if err != nil || e.Host != "h" {
		t.Fatalf("%+v %v", e, err)
	}
	if err := WriteEnrollFile(p, EnrollFile{Version: 1, Host: "h", WSPath: "ws"}, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEnrollFile(p, pass); err == nil || !strings.Contains(err.Error(), "ws path") {
		t.Fatalf("invalid ws path: %v", err)
	}
	// Protocol allowlist: a bogus value is refused (it would pin every
	// later dial to a nonexistent transport); empty is OK (old files
	// written before the field existed mean auto).
	if err := WriteEnrollFile(p, EnrollFile{Version: 1, Host: "h", Protocol: "bogus"}, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEnrollFile(p, pass); err == nil || !strings.Contains(err.Error(), "protocol") {
		t.Fatalf("bogus protocol: %v", err)
	}
	if err := WriteEnrollFile(p, EnrollFile{Version: 1, Host: "h"}, pass); err != nil {
		t.Fatal(err)
	}
	e, err = ReadEnrollFile(p, pass)
	if err != nil || e.Protocol != "" {
		t.Fatalf("protocol-less file: %+v %v", e, err)
	}
}

// TestEnrollFileEncrypted pins the envelope: the payload never appears in
// the clear, a wrong passphrase and a tampered byte both fail the AEAD tag,
// and a plaintext (pre-encryption) file is rejected with a clear message.
func TestEnrollFileEncrypted(t *testing.T) {
	const pass = "correct horse battery staple"
	p := filepath.Join(t.TempDir(), "e.json")
	in := EnrollFile{Version: 1, Host: "edge.example.com", IP: "203.0.113.7", Port: 8443, Protocol: "wsn",
		ServerNoisePub: bytes.Repeat([]byte{7}, 32),
		ServerVerifyCA: []byte("-----BEGIN CERTIFICATE-----\nxx\n"),
		Salt:           bytes.Repeat([]byte{9}, 32)}
	if err := WriteEnrollFile(p, in, pass); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"edge.example.com", "203.0.113.7", "BEGIN CERTIFICATE"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Errorf("enroll file leaks %q in the clear:\n%s", leak, raw)
		}
	}
	var env enrollEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("envelope not JSON: %v", err)
	}
	if env.Format != enrollFormat || len(env.KDFSalt) != 32 || len(env.Nonce) == 0 || len(env.Ciphertext) == 0 {
		t.Fatalf("envelope fields wrong: %+v", env)
	}

	got, err := ReadEnrollFile(p, pass)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != in.Host || got.IP != in.IP || got.Port != in.Port || got.Protocol != in.Protocol ||
		!bytes.Equal(got.Salt, in.Salt) || !bytes.Equal(got.ServerNoisePub, in.ServerNoisePub) ||
		!bytes.Equal(got.ServerVerifyCA, in.ServerVerifyCA) {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	if _, err := ReadEnrollFile(p, "wrong passphrase entirely"); err == nil ||
		!strings.Contains(err.Error(), "cannot decrypt") {
		t.Fatalf("wrong passphrase err = %v", err)
	}

	// Flip one ciphertext byte: the AEAD tag must fail.
	env.Ciphertext[0] ^= 0xff
	tampered, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEnrollFile(p, pass); err == nil || !strings.Contains(err.Error(), "cannot decrypt") {
		t.Fatalf("tampered ciphertext err = %v", err)
	}

	// Tampering with the header (the AAD) must also fail.
	env.Ciphertext[0] ^= 0xff
	env.KDFSalt[0] ^= 0xff
	badHeader, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, badHeader, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEnrollFile(p, pass); err == nil || !strings.Contains(err.Error(), "cannot decrypt") {
		t.Fatalf("tampered header err = %v", err)
	}

	// A plaintext file (the pre-encryption format) is not an envelope.
	plain, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, plain, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEnrollFile(p, pass); err == nil ||
		!strings.Contains(err.Error(), "not an encrypted enrollment file") {
		t.Fatalf("plaintext file err = %v", err)
	}
}

func TestRenewRollsServerCertOnly(t *testing.T) {
	dir := t.TempDir()
	if err := Init(InitOptions{DataDir: dir, Host: "h", Port: 443, Passphrase: "correct horse battery",
		EnrollOut: filepath.Join(dir, "client.enroll")}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "keys", "server.crt"))
	if err := Renew(dir, "", ""); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "keys", "server.crt"))
	if bytes.Equal(before, after) {
		t.Fatal("server cert unchanged after renew")
	}
	// client certs are never touched server-side: no such files exist
	if _, err := os.Stat(filepath.Join(dir, "keys", "client.crt")); err == nil {
		t.Fatal("client certs must never exist server-side")
	}
}

func TestValidateHostRejectsBadSANs(t *testing.T) {
	// A host that would produce a wildcard or malformed SAN must be rejected
	// before it reaches x509.CreateCertificate (which does not validate
	// DNSNames) — otherwise it either widens trust or bricks every client.
	bad := []string{
		"*.example.com",                          // wildcard widens the cert to the whole set
		"bad host!",                              // space + bang: invalid DNS SAN
		"..",                                     // empty labels
		"a..b",                                   // empty middle label
		"-bad.example",                           // label starts with hyphen
		"bad-.example",                           // label ends with hyphen
		"café.example",                           // non-IA5
		strings.Repeat("a", 64) + ".example.com", // label > 63
	}
	for _, h := range bad {
		if err := validateHost(h); err == nil {
			t.Errorf("validateHost(%q) = nil, want error", h)
		}
	}
	good := []string{
		"example.com",
		"vps.example.com",
		"h",            // single label (used by tests / bare hosts)
		"203.0.113.7",  // an IP host is allowed (goes to IPAddresses)
		"example.com.", // trailing dot (FQDN) is fine
	}
	for _, h := range good {
		if err := validateHost(h); err != nil {
			t.Errorf("validateHost(%q) = %v, want nil", h, err)
		}
	}
}

func TestInitRejectsBadHostAndProtocol(t *testing.T) {
	dir := t.TempDir()
	err := Init(InitOptions{DataDir: dir, Host: "*.example.com", Port: 443,
		Passphrase: "correct horse battery"})
	if err == nil || !strings.Contains(err.Error(), "--host") {
		t.Fatalf("wildcard host err = %v, want --host rejection", err)
	}
	err = Init(InitOptions{DataDir: dir, Host: "bad host!", Port: 443,
		Passphrase: "correct horse battery"})
	if err == nil || !strings.Contains(err.Error(), "--host") {
		t.Fatalf("malformed host err = %v, want --host rejection", err)
	}
	// Protocol allowlist: the wizard's free-text answer and the --protocol flag
	// both land here, so an unknown protocol is refused before it reaches config.
	err = Init(InitOptions{DataDir: dir, Host: "vps.example.com", Port: 443,
		DefaultProtocol: "tc", Passphrase: "correct horse battery"})
	if err == nil || !strings.Contains(err.Error(), "--protocol") {
		t.Fatalf("bad protocol err = %v, want --protocol rejection", err)
	}
	// wsn is in the allowlist (cleartext Noise-WebSocket, wsn design).
	wsnDir := t.TempDir()
	if err := Init(InitOptions{DataDir: wsnDir, Host: "vps.example.com", Port: 443,
		DefaultProtocol: "wsn", Passphrase: "correct horse battery"}); err != nil {
		t.Fatalf("wsn protocol rejected: %v", err)
	}
}

func TestRenewRejectsBadHost(t *testing.T) {
	dir := t.TempDir()
	if err := Init(InitOptions{DataDir: dir, Host: "vps.example.com", Port: 443,
		Passphrase: "correct horse battery", EnrollOut: filepath.Join(dir, "client.enroll")}); err != nil {
		t.Fatal(err)
	}
	// A bad host on renew must fail BEFORE config/cert are touched, or the
	// install is silently bricked (bad SAN + never-retry identity error).
	err := Renew(dir, "bad host!", "")
	if err == nil || !strings.Contains(err.Error(), "--host") {
		t.Fatalf("renew bad host err = %v, want --host rejection", err)
	}
	cfg, lerr := config.Load(dir)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if cfg.Host != "vps.example.com" {
		t.Fatalf("config.Host = %q, want unchanged vps.example.com", cfg.Host)
	}
}

func TestGenPassphraseEntropy(t *testing.T) {
	a, err := GenPassphrase()
	if err != nil || len(a) != 24 {
		t.Fatalf("%q %v", a, err)
	}
	if b, _ := GenPassphrase(); a == b {
		t.Fatal("not random")
	}
	if err := VerifyPassphrasePolicy(a); err != nil {
		t.Fatalf("generator output rejected: %v", err)
	}
}
