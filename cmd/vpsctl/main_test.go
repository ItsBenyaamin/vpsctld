package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpscontroller/internal/vault"
)

// useTempVaultRoot points os.UserConfigDir at a scratch dir (Linux reads
// XDG_CONFIG_HOME) and returns the vault path that lives there.
func useTempVaultRoot(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", d)
	dir := filepath.Join(d, "vpsctl")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vault.vpv")
	st, err := vault.Create(path, "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	return path
}

// TestPurgeVaultConfirmed: "y" deletes the vault directory.
func TestPurgeVaultConfirmed(t *testing.T) {
	path := useTempVaultRoot(t)
	var out bytes.Buffer
	code, err := run(context.Background(), []string{"purge"}, strings.NewReader("y\n"), &out, io.Discard)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Errorf("vault must be gone, stat err = %v", statErr)
	}
	if !strings.Contains(out.String(), "purge the vault?") {
		t.Errorf("missing confirm prompt:\n%s", out.String())
	}
}

// TestPurgeVaultCancelled: "n" keeps the vault.
func TestPurgeVaultCancelled(t *testing.T) {
	path := useTempVaultRoot(t)
	var out bytes.Buffer
	code, err := run(context.Background(), []string{"purge"}, strings.NewReader("n\n"), &out, io.Discard)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Errorf("vault must be kept on cancel: %v", statErr)
	}
	if !strings.Contains(out.String(), "cancelled") {
		t.Errorf("missing cancelled note:\n%s", out.String())
	}
}

// TestPurgeVaultAbsent: no vault → clean no-op, exit 0.
func TestPurgeVaultAbsent(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var out bytes.Buffer
	code, err := run(context.Background(), []string{"purge"}, strings.NewReader(""), &out, io.Discard)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "nothing to purge") {
		t.Errorf("missing nothing-to-purge note:\n%s", out.String())
	}
}

// TestPasswdRekeysVault: old password unlocks, new password re-keys — the
// old one no longer opens the vault afterwards.
func TestPasswdRekeysVault(t *testing.T) {
	path := useTempVaultRoot(t)
	var out bytes.Buffer
	in := strings.NewReader("vault pass\nnew pass\nnew pass\n")
	code, err := run(context.Background(), []string{"passwd"}, in, &out, io.Discard)
	if err != nil {
		t.Fatalf("passwd: %v", err)
	}
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	s, err := vault.Open(path, "new pass")
	if err != nil {
		t.Fatalf("open with new password: %v", err)
	}
	s.Close()
	if _, err := vault.Open(path, "vault pass"); err == nil {
		t.Fatal("old password should no longer open the vault")
	}
	if !strings.Contains(out.String(), "vault password changed") {
		t.Errorf("missing confirmation:\n%s", out.String())
	}
}

// TestPasswdMismatch: differing confirm leaves the vault untouched.
func TestPasswdMismatch(t *testing.T) {
	path := useTempVaultRoot(t)
	in := strings.NewReader("vault pass\nx\ny\n")
	code, err := run(context.Background(), []string{"passwd"}, in, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("want mismatch error, got %v", err)
	}
	if code == 0 {
		t.Fatal("code should be non-zero")
	}
	s, oerr := vault.Open(path, "vault pass")
	if oerr != nil {
		t.Fatalf("vault must still open with the old password: %v", oerr)
	}
	s.Close()
}

// TestSetProfileRoundTrip: set edits only the dial-side fields and persists
// them in the vault; --host is refused.
func TestSetProfileRoundTrip(t *testing.T) {
	path := useTempVaultRoot(t)
	s, err := vault.Open(path, "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	s.Data().Profiles = []vault.Profile{{ID: "p1", Name: "laptop", Host: "example.com", Port: 19996}}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s.Close()

	var out bytes.Buffer
	code, err := run(context.Background(),
		[]string{"set", "--profile", "laptop", "--ws-path", "/edge", "--port", "8443", "--dial-host", "10.0.0.9"},
		strings.NewReader("vault pass\n"), &out, io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("set: code=%d err=%v\n%s", code, err, out.String())
	}

	s, err = vault.Open(path, "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := s.Data().Profiles[0]
	if p.WSPath != "/edge" || p.Port != 8443 || p.DialHostOverride != "10.0.0.9" {
		t.Fatalf("profile = %+v, want ws=/edge port=8443 dial=10.0.0.9", p)
	}
	if p.Host != "example.com" {
		t.Fatalf("host changed to %q — must stay the cert identity", p.Host)
	}

	if code, err := run(context.Background(),
		[]string{"set", "--profile", "laptop", "--host", "evil.example"},
		strings.NewReader("vault pass\n"), io.Discard, io.Discard); err == nil || code == 0 {
		t.Fatal("--host must be refused")
	}
}

// TestSetDialHostNormalizesAndClears: a pasted URL is reduced to its host on
// input, and --clear-dial-host removes a stored pin (the recovery path for a
// vault that already holds a URL from an older build).
func TestSetDialHostNormalizesAndClears(t *testing.T) {
	path := useTempVaultRoot(t)
	s, err := vault.Open(path, "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	s.Data().Profiles = []vault.Profile{{ID: "p1", Name: "laptop", Host: "example.com", Port: 19996}}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s.Close()

	if code, err := run(context.Background(),
		[]string{"set", "--profile", "laptop", "--dial-host", "https://203.0.113.7:8443/portal"},
		strings.NewReader("vault pass\n"), io.Discard, io.Discard); err != nil || code != 0 {
		t.Fatalf("set --dial-host: code=%d err=%v", code, err)
	}
	s, err = vault.Open(path, "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Data().Profiles[0].DialHostOverride; got != "203.0.113.7:8443" {
		t.Fatalf("stored dial pin = %q, want the normalized host 203.0.113.7:8443", got)
	}
	s.Close()

	if code, err := run(context.Background(),
		[]string{"set", "--profile", "laptop", "--dial-host", "203.0.113.7", "--clear-dial-host"},
		strings.NewReader("vault pass\n"), io.Discard, io.Discard); err == nil || code == 0 {
		t.Fatal("--dial-host with --clear-dial-host must be refused")
	}

	if code, err := run(context.Background(),
		[]string{"set", "--profile", "laptop", "--clear-dial-host"},
		strings.NewReader("vault pass\n"), io.Discard, io.Discard); err != nil || code != 0 {
		t.Fatalf("set --clear-dial-host: code=%d err=%v", code, err)
	}
	s, err = vault.Open(path, "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.Data().Profiles[0].DialHostOverride; got != "" {
		t.Fatalf("stored dial pin = %q, want it cleared", got)
	}
}

// TestStoredURLDialHostFailsAtUnlock: a bad pin already in the vault is
// refused before any dial, with the profile name and both fix commands.
func TestStoredURLDialHostFailsAtUnlock(t *testing.T) {
	path := useTempVaultRoot(t)
	s, err := vault.Open(path, "vault pass")
	if err != nil {
		t.Fatal(err)
	}
	s.Data().Profiles = []vault.Profile{{
		ID: "p1", Name: "laptop", Host: "example.com", Port: 8443,
		DialHostOverride: "https://example.net",
	}}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s.Close()

	var out bytes.Buffer
	code, err := run(context.Background(),
		[]string{"run", "--profile", "laptop", "--", "true"},
		strings.NewReader("vault pass\n"), &out, io.Discard)
	if err == nil || code == 0 {
		t.Fatalf("run with a URL dial pin: code=%d err=%v, want a refusal", code, err)
	}
	for _, want := range []string{"laptop", "is a URL", "--clear-dial-host"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want %q", err, want)
		}
	}
}
