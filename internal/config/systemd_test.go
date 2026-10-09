package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWriteUnitSpec54 pins the unit to spec §5.4 exactly — including the
// deliberately absent hardening that would break decision A (root for real).
func TestWriteUnitSpec54(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpsctld.service")
	if err := WriteUnit(path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := `[Unit]
Description=VPS Emergency Access Daemon
After=network-online.target

[Service]
ExecStart=/usr/local/bin/vpsctld server
Restart=always
RestartSec=2
User=root
NoNewPrivileges=yes
PrivateTmp=yes
LimitCORE=0
LimitNOFILE=4096
TasksMax=256

[Install]
WantedBy=multi-user.target`
	got := strings.TrimSpace(string(b))
	if got != want {
		t.Errorf("unit mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
	// The "deliberately absent" list (spec §5.4): these would break the
	// root-shell/file model, so their absence is part of the contract.
	for _, absent := range []string{
		"ProtectSystem", "ProtectHome", "SystemCallFilter",
		"RestrictNamespaces", "ReadWritePaths", "CapabilityBoundingSet",
	} {
		if strings.Contains(string(b), absent) {
			t.Errorf("unit must not contain %s (spec §5.4 deliberately absent)", absent)
		}
	}
}
