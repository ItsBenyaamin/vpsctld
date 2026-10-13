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
