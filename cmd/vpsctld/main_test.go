package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpscontroller/internal/client"
	"vpscontroller/internal/config"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/server"
)

// initRun runs `vpsctld init` with a generated passphrase and returns stdout.
func initRun(t *testing.T, dir string) string {
	t.Helper()
	var out bytes.Buffer
	if err := run([]string{
		"init", "--data-dir", dir, "--host", "127.0.0.1", "--gen-passphrase",
	}, &bytes.Buffer{}, &out); err != nil {
		t.Fatalf("init: %v\n%s", err, out.String())
	}
	return out.String()
}

// genPassFromOutput extracts the raw (undashed) generated passphrase from
// init's stdout: the line after the "generated passphrase" marker.
func genPassFromOutput(t *testing.T, out string) string {
	t.Helper()
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		if strings.Contains(l, "generated passphrase") && i+1 < len(lines) {
			return strings.ReplaceAll(strings.TrimSpace(lines[i+1]), "-", "")
		}
	}
	t.Fatalf("no generated passphrase in output:\n%s", out)
	return ""
}

// TestInitGenPassphrase covers test 1: files exist, verifier 0600,
// dir 0700, and the raw passphrase appears in NO data-dir file (non-
// reversible store); output carries the passphrase + CA/Noise fingerprints.
func TestInitGenPassphrase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	out := initRun(t, dir)
	raw := genPassFromOutput(t, out)

	for _, f := range []string{"config.json", filepath.Join("keys", "verifier"), "client.enroll"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s: %v", f, err)
		}
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Errorf("data dir perms = %o, want 0700", st.Mode().Perm())
	}
	v, err := os.Stat(filepath.Join(dir, "keys", "verifier"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Mode().Perm() != 0o600 {
		t.Errorf("verifier perms = %o, want 0600", v.Mode().Perm())
	}
	// no file under the data dir may contain the passphrase (raw or grouped)
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(raw)) {
			t.Errorf("passphrase found in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"generated passphrase", "CA fingerprint", "Noise fingerprint"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

// TestInitTypedPassphrase: short typed passphrase and mismatched confirm
// (test 2) — exact wording.
func TestInitTypedPassphrase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	err := run([]string{"init", "--data-dir", dir, "--host", "127.0.0.1"},
		strings.NewReader("abcde\nabcde\n"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "passphrase too short — minimum 16 characters") {
		t.Fatalf("short passphrase err = %v", err)
	}
	err = run([]string{"init", "--data-dir", dir, "--host", "127.0.0.1"},
		strings.NewReader("correct horse battery staple\ncorrect horse battery staplZ\n"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "passphrases do not match") {
		t.Fatalf("mismatch err = %v", err)
	}
}

// TestInitTwice: refuses without --force, allows with it (test 3).
func TestInitTwice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initRun(t, dir)
	var out bytes.Buffer
	err := run([]string{"init", "--data-dir", dir, "--host", "127.0.0.1", "--gen-passphrase"},
		&bytes.Buffer{}, &out)
	if err == nil || !strings.Contains(err.Error(), "already initialized — use --force to overwrite") {
		t.Fatalf("second init err = %v", err)
	}
	out.Reset()
	if err := run([]string{"init", "--data-dir", dir, "--host", "127.0.0.1",
		"--gen-passphrase", "--force"}, &bytes.Buffer{}, &out); err != nil {
		t.Fatalf("init --force: %v", err)
	}
}

// TestEnrollFileReemit: the re-emitted bootstrap file parses with every
// public field and carries no private material (test 4). Deviation
// from the plan's literal `BEGIN` absence: server_verify_ca_pem IS PEM, so
// the assertion is `PRIVATE KEY` — the actual private-material marker.
func TestEnrollFileReemit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initOut := initRun(t, dir)
	pass := genPassFromOutput(t, initOut)
	again := filepath.Join(t.TempDir(), "again.enroll")
	if err := run([]string{"enroll-file", "--data-dir", dir, "--out", again},
		strings.NewReader(pass+"\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	e, err := pki.ReadEnrollFile(again, pass)
	if err != nil {
		t.Fatal(err)
	}
	if e.Host != "127.0.0.1" || e.Port != 443 || e.Protocol != "" ||
		len(e.Salt) != 32 || len(e.ServerNoisePub) != 32 || len(e.ServerVerifyCA) == 0 {
		t.Errorf("enroll fields wrong: %+v", e)
	}
	b, err := os.ReadFile(again)
	if err != nil {
		t.Fatal(err)
	}
	// The file is an encrypted envelope: no private material, and none of
	// the payload (host, CA PEM, verifier salt) appears in the clear.
	for _, absent := range []string{"PRIVATE KEY", "PASSPHRASE", "127.0.0.1", "BEGIN CERTIFICATE"} {
		if strings.Contains(string(b), absent) {
			t.Errorf("enroll file contains %q", absent)
		}
	}
}

// TestRevokeRenewEnrollment: revoke is immediate, renew rotates only
// the server cert, and a closed window rejects a live enrollment with
// the exact wire string (test 5).
func TestRevokeRenewEnrollment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initRun(t, dir)
	for _, d := range []struct{ name, serial string }{{"dev1", "1111"}, {"dev2", "2222"}} {
		d := d
		if err := config.Modify(dir, func(s *config.Server) error {
			return s.AddDevice(config.Device{Name: d.name, Serial: d.serial, TlsPub: []byte(d.serial), NoisePub: []byte(d.serial + strings.Repeat("0", 32-len(d.serial)))})
		}); err != nil {
			t.Fatal(err)
		}
	}

	if err := run([]string{"revoke", "--data-dir", dir, "--name", "dev1"},
		&bytes.Buffer{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Authorized) != 1 || cfg.Authorized[0].Name != "dev2" {
		t.Fatalf("allowlist after revoke = %+v", cfg.Authorized)
	}
	if !cfg.EnrollmentClosed {
		t.Fatal("revoke must close the enrollment window")
	}

	crtPath := filepath.Join(dir, "keys", "server.crt")
	before, err := os.ReadFile(crtPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"renew", "--data-dir", dir}, &bytes.Buffer{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(crtPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, after) {
		t.Error("server cert did not rotate")
	}
	cfg2, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg2.Authorized) != 1 || cfg2.Authorized[0].Serial != "2222" {
		t.Errorf("renew must not touch the allowlist: %+v", cfg2.Authorized)
	}

	if err := run([]string{"enrollment", "closed", "--data-dir", dir},
		&bytes.Buffer{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	cfg3, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg3.EnrollmentClosed {
		t.Fatal("enrollment_closed not set")
	}

	// live enrollment attempt against the real daemon core → exact string
	verifier, err := config.LoadVerifier(dir)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "keys", "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	core := server.NewCore(cfg3, verifier, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ln, err := core.ListenMux(ctx, dir, "127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	_, devPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	noiseKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "late"},
	}, devPriv)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	_, err = client.Enroll(ctx, client.EnrollOptions{
		Enroll:     &pki.EnrollFile{Host: "127.0.0.1", Port: port, ServerVerifyCA: caPEM},
		Verifier:   verifier,
		DeviceName: "late",
		CSR:        csrPEM,
		NoisePriv:  noiseKey.Bytes(),
	})
	if err == nil || !strings.Contains(err.Error(), "enrollment closed") {
		t.Fatalf("enroll over closed window err = %v", err)
	}
}

// TestInstall: unit written, systemctl called in order daemon-reload then
// enable --now; unknown flags rejected by the flag parser (test 6).
func TestInstall(t *testing.T) {
	unit := filepath.Join(t.TempDir(), "vpsctld.service")
	oldPath, oldSys := unitPath, systemctl
	var calls [][]string
	unitPath = unit
	systemctl = func(args ...string) error {
		calls = append(calls, append([]string(nil), args...))
		return nil
	}
	t.Cleanup(func() { unitPath, systemctl = oldPath, oldSys })

	if err := run([]string{"install"}, &bytes.Buffer{}, io.Discard); err != nil {
		t.Fatalf("install: %v", err)
	}
	b, err := os.ReadFile(unit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "ExecStart=/usr/local/bin/vpsctld server") {
		t.Error("unit missing ExecStart line")
	}
	if len(calls) != 2 ||
		strings.Join(calls[0], " ") != "daemon-reload" ||
		strings.Join(calls[1], " ") != "enable --now vpsctld" {
		t.Errorf("systemctl calls = %v", calls)
	}

	err = run([]string{"install", "--protocol", "tcp"}, &bytes.Buffer{}, io.Discard)
	if err == nil {
		t.Fatal("install must reject --protocol (no protocol flag — the listen protocol is set at init/config time)")
	}
}

// TestServerInsecureVerifier: the server refuses a world-readable verifier
// before binding anything (test 7).
func TestServerInsecureVerifier(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initRun(t, dir)
	vpath := filepath.Join(dir, "keys", "verifier")
	if err := os.Chmod(vpath, 0o644); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"server", "--data-dir", dir}, &bytes.Buffer{}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "insecure permissions on "+strconv.Quote(vpath)) {
		t.Fatalf("err = %v, want insecure permissions on %s", err, vpath)
	}
}

// swapLifecycleHooks points unitPath/systemctl/killForeground at test doubles
// and records every call, in order.
func swapLifecycleHooks(t *testing.T, unit string) *[][]string {
	t.Helper()
	oldPath, oldSys, oldKill := unitPath, systemctl, killForeground
	var calls [][]string
	unitPath = unit
	systemctl = func(args ...string) error {
		calls = append(calls, append([]string{"systemctl"}, args...))
		return nil
	}
	killForeground = func(io.Writer) {
		calls = append(calls, []string{"killForeground"})
	}
	t.Cleanup(func() { unitPath, systemctl, killForeground = oldPath, oldSys, oldKill })
	return &calls
}

// TestStop: disables the unit and kills any foreground daemon, in that
// order, without touching the data directory.
func TestStop(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initRun(t, dir)
	calls := swapLifecycleHooks(t, filepath.Join(t.TempDir(), "vpsctld.service"))

	var out bytes.Buffer
	if err := run([]string{"stop"}, &bytes.Buffer{}, &out); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if len(*calls) != 2 ||
		strings.Join((*calls)[0], " ") != "systemctl disable --now vpsctld" ||
		strings.Join((*calls)[1], " ") != "killForeground" {
		t.Errorf("calls = %v", *calls)
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json")); err != nil {
		t.Errorf("stop must not touch the data dir: %v", err)
	}
}

// TestPurgeCancel: a "n" answer removes nothing.
func TestPurgeCancel(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initRun(t, dir)
	unit := filepath.Join(t.TempDir(), "vpsctld.service")
	if err := os.WriteFile(unit, []byte("[Unit]"), 0o644); err != nil {
		t.Fatal(err)
	}
	calls := swapLifecycleHooks(t, unit)

	if err := run([]string{"purge", "--data-dir", dir}, strings.NewReader("n\n"), io.Discard); err != nil {
		t.Fatalf("purge n: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json")); err != nil {
		t.Errorf("purge must keep the data dir on cancel: %v", err)
	}
	if _, err := os.Stat(unit); err != nil {
		t.Errorf("purge must keep the unit on cancel: %v", err)
	}
	if len(*calls) != 0 {
		t.Errorf("cancelled purge must not call systemctl/killForeground: %v", *calls)
	}
}

// TestServerPIDsExcludesSelf: the teardown command must never signal its own
// pid, or purge kills itself before removing anything.
func TestServerPIDsExcludesSelf(t *testing.T) {
	got := serverPIDs([]byte("12\n34\n"), 34)
	if len(got) != 1 || got[0] != 12 {
		t.Fatalf("serverPIDs = %v, want [12]", got)
	}
	if got := serverPIDs([]byte("34\n"), 34); len(got) != 0 {
		t.Fatalf("self-only pgrep must yield no pids, got %v", got)
	}
}

// TestPurgeConfirmed: stop + unit removal + daemon-reload + data dir gone.
func TestPurgeConfirmed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initRun(t, dir)
	unit := filepath.Join(t.TempDir(), "vpsctld.service")
	if err := os.WriteFile(unit, []byte("[Unit]"), 0o644); err != nil {
		t.Fatal(err)
	}
	calls := swapLifecycleHooks(t, unit)

	var out bytes.Buffer
	if err := run([]string{"purge", "--data-dir", dir}, strings.NewReader("y\n"), &out); err != nil {
		t.Fatalf("purge y: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("data dir must be gone, stat err = %v", err)
	}
	if _, err := os.Stat(unit); !os.IsNotExist(err) {
		t.Errorf("unit must be gone, stat err = %v", err)
	}
	var sawReload bool
	for _, c := range *calls {
		if strings.Join(c, " ") == "systemctl daemon-reload" {
			sawReload = true
		}
	}
	if !sawReload {
		t.Errorf("purge must daemon-reload after removing the unit: %v", *calls)
	}
}

// TestUninstallRemovesBinary: purge plus the binary itself.
func TestUninstallRemovesBinary(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initRun(t, dir)
	unit := filepath.Join(t.TempDir(), "vpsctld.service")
	if err := os.WriteFile(unit, []byte("[Unit]"), 0o644); err != nil {
		t.Fatal(err)
	}
	swapLifecycleHooks(t, unit)
	exe := filepath.Join(t.TempDir(), "vpsctld")
	if err := os.WriteFile(exe, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldExe := executable
	executable = func() (string, error) { return exe, nil }
	t.Cleanup(func() { executable = oldExe })

	if err := run([]string{"uninstall", "--data-dir", dir}, strings.NewReader("y\n"), io.Discard); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	for _, p := range []string{dir, unit, exe} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s must be gone, stat err = %v", p, err)
		}
	}
}

// TestInitLimits: init flags reach config.json.
func TestInitLimits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	var out bytes.Buffer
	if err := run([]string{
		"init", "--data-dir", dir, "--host", "127.0.0.1", "--gen-passphrase",
		"--max-sessions", "2", "--max-connections", "64",
		"--max-connections-per-ip", "8", "--max-handshakes", "32",
	}, &bytes.Buffer{}, &out); err != nil {
		t.Fatalf("init: %v\n%s", err, out.String())
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxSessions != 2 || cfg.MaxConnections != 64 ||
		cfg.MaxConnectionsPerIP != 8 || cfg.MaxHandshakes != 32 {
		t.Fatalf("limits = %d/%d/%d/%d", cfg.MaxSessions, cfg.MaxConnections,
			cfg.MaxConnectionsPerIP, cfg.MaxHandshakes)
	}
	if err := run([]string{
		"init", "--data-dir", filepath.Join(t.TempDir(), "bad"), "--host", "127.0.0.1",
		"--gen-passphrase", "--max-connections", "0",
	}, &bytes.Buffer{}, io.Discard); err == nil || !strings.Contains(err.Error(), "--max-connections must be positive") {
		t.Fatalf("zero limit err = %v", err)
	}
}

// TestConfigLimits: config updates limits without a ws-path and does not
// require regenerating the enrollment file.
func TestConfigLimits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initRun(t, dir)
	before, err := os.ReadFile(filepath.Join(dir, "client.enroll"))
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{
		"config", "--data-dir", dir, "--max-sessions", "3",
		"--max-connections", "32", "--max-connections-per-ip", "6",
		"--max-handshakes", "12",
	}, &bytes.Buffer{}, io.Discard); err != nil {
		t.Fatalf("config: %v", err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxSessions != 3 || cfg.MaxConnections != 32 ||
		cfg.MaxConnectionsPerIP != 6 || cfg.MaxHandshakes != 12 {
		t.Fatalf("limits = %d/%d/%d/%d", cfg.MaxSessions, cfg.MaxConnections,
			cfg.MaxConnectionsPerIP, cfg.MaxHandshakes)
	}
	after, err := os.ReadFile(filepath.Join(dir, "client.enroll"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("limits update must not regenerate client.enroll")
	}
	if err := run([]string{"config", "--data-dir", dir, "--max-handshakes", "-1"},
		&bytes.Buffer{}, io.Discard); err == nil || !strings.Contains(err.Error(), "--max-handshakes must be positive") {
		t.Fatalf("negative limit err = %v", err)
	}
	if err := run([]string{"config", "--data-dir", dir}, &bytes.Buffer{}, io.Discard); err == nil {
		t.Fatal("config with no settings must be refused")
	}
}

// init --protocol lands in both the server config and the enrollment
// file (the server listens only on it and clients pin strictly to it);
// empty/all stores "" (all five, auto-ladder); a bogus value is refused.
func TestInitProtocolStoredInEnrollFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	var out bytes.Buffer
	if err := run([]string{
		"init", "--data-dir", dir, "--host", "127.0.0.1", "--gen-passphrase", "--protocol", "wsn",
	}, &bytes.Buffer{}, &out); err != nil {
		t.Fatalf("init: %v\n%s", err, out.String())
	}
	pass := genPassFromOutput(t, out.String())
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultProtocol != "wsn" {
		t.Fatalf("config protocol = %q, want wsn", cfg.DefaultProtocol)
	}
	e, err := pki.ReadEnrollFile(filepath.Join(dir, "client.enroll"), pass)
	if err != nil {
		t.Fatal(err)
	}
	if e.Protocol != "wsn" {
		t.Fatalf("enroll protocol = %q, want wsn", e.Protocol)
	}
	// Re-emitted enroll files carry it too (writeEnrollFile path).
	again := filepath.Join(t.TempDir(), "again.enroll")
	if err := run([]string{"enroll-file", "--data-dir", dir, "--out", again},
		strings.NewReader(pass+"\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	e, err = pki.ReadEnrollFile(again, pass)
	if err != nil {
		t.Fatal(err)
	}
	if e.Protocol != "wsn" {
		t.Fatalf("re-emitted enroll protocol = %q, want wsn", e.Protocol)
	}
	// --protocol all stores "" in both files (all five, auto-ladder).
	allDir := filepath.Join(t.TempDir(), "all")
	var allOut bytes.Buffer
	if err := run([]string{
		"init", "--data-dir", allDir, "--host", "127.0.0.1", "--gen-passphrase", "--protocol", "all",
	}, &bytes.Buffer{}, &allOut); err != nil {
		t.Fatalf("init --protocol all: %v\n%s", err, allOut.String())
	}
	allCfg, err := config.Load(allDir)
	if err != nil {
		t.Fatal(err)
	}
	if allCfg.DefaultProtocol != "" {
		t.Fatalf("all: config protocol = %q, want \"\"", allCfg.DefaultProtocol)
	}
	allEnroll, err := pki.ReadEnrollFile(filepath.Join(allDir, "client.enroll"), genPassFromOutput(t, allOut.String()))
	if err != nil {
		t.Fatal(err)
	}
	if allEnroll.Protocol != "" {
		t.Fatalf("all: enroll protocol = %q, want \"\"", allEnroll.Protocol)
	}
	var bad bytes.Buffer
	badDir := filepath.Join(t.TempDir(), "bad")
	if err := run([]string{
		"init", "--data-dir", badDir, "--host", "127.0.0.1", "--gen-passphrase", "--protocol", "bogus",
	}, &bytes.Buffer{}, &bad); err == nil {
		t.Fatal("bogus --protocol must be refused")
	}
}

// TestConfigWSPath: config edits the stored path and regenerates the
// encrypted enrollment file; invalid paths are refused.
func TestConfigWSPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initOut := initRun(t, dir)
	pass := genPassFromOutput(t, initOut)
	if err := run([]string{"config", "--data-dir", dir, "--ws-path", "/edge"},
		strings.NewReader(pass+"\n"), io.Discard); err != nil {
		t.Fatalf("config: %v", err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WSPath != "/edge" {
		t.Fatalf("config ws path = %q, want /edge", cfg.WSPath)
	}
	e, err := pki.ReadEnrollFile(filepath.Join(dir, "client.enroll"), pass)
	if err != nil {
		t.Fatal(err)
	}
	if e.EffectiveWSPath() != "/edge" {
		t.Fatalf("enroll ws path = %q, want /edge", e.EffectiveWSPath())
	}
	if err := run([]string{"config", "--data-dir", dir, "--ws-path", "nope"},
		&bytes.Buffer{}, io.Discard); err == nil {
		t.Fatal("invalid ws path must be refused")
	}
}

// TestConfigProtocol: config --protocol pins single-protocol listening,
// regenerates the enrollment file with the pin, and --protocol all clears
// it back to "" (all five). A bogus value is refused.
func TestConfigProtocol(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	initOut := initRun(t, dir)
	pass := genPassFromOutput(t, initOut)

	var out bytes.Buffer
	if err := run([]string{"config", "--data-dir", dir, "--protocol", "wsn"},
		strings.NewReader(pass+"\n"), &out); err != nil {
		t.Fatalf("config --protocol wsn: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "restart vpsctld") || !strings.Contains(out.String(), "redistribute") {
		t.Fatalf("config output = %q, want restart+redistribute note", out.String())
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultProtocol != "wsn" {
		t.Fatalf("config protocol = %q, want wsn", cfg.DefaultProtocol)
	}
	e, err := pki.ReadEnrollFile(filepath.Join(dir, "client.enroll"), pass)
	if err != nil {
		t.Fatal(err)
	}
	if e.Protocol != "wsn" {
		t.Fatalf("enroll protocol = %q, want wsn", e.Protocol)
	}

	out.Reset()
	if err := run([]string{"config", "--data-dir", dir, "--protocol", "all"},
		strings.NewReader(pass+"\n"), &out); err != nil {
		t.Fatalf("config --protocol all: %v\n%s", err, out.String())
	}
	cfg, err = config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultProtocol != "" {
		t.Fatalf("config protocol after all = %q, want \"\" (all five)", cfg.DefaultProtocol)
	}
	e, err = pki.ReadEnrollFile(filepath.Join(dir, "client.enroll"), pass)
	if err != nil {
		t.Fatal(err)
	}
	if e.Protocol != "" {
		t.Fatalf("enroll protocol after all = %q, want \"\" (auto-ladder)", e.Protocol)
	}

	if err := run([]string{"config", "--data-dir", dir, "--protocol", "bogus"},
		&bytes.Buffer{}, io.Discard); err == nil || !strings.Contains(err.Error(), "--protocol") {
		t.Fatalf("bogus --protocol err = %v, want --protocol rejection", err)
	}
}
