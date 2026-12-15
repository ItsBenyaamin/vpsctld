package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpscontroller/internal/config"
)

// The interactive wizard must accept a default
// for every prompt on a bare newline, and the values must reach the same
// config the flag path produces. Feeding only newlines exercises exactly
// that: whatever the flag defaults are must be what gets written.
func TestInitInteractiveDefaults(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	// 15 prompts in order: data dir, domain, ip, reverse-proxy, port, bind,
	// ws path, four limits, protocol, gen-passphrase, out, force — then the
	// passphrase pair (which --gen-passphrase skips).
	in := strings.NewReader(strings.Repeat("\n", 16))
	var out bytes.Buffer
	if err := run([]string{
		"init", "--data-dir", dir, "--host", "127.0.0.1", "--interactive", "--gen-passphrase",
	}, in, &out); err != nil {
		t.Fatalf("interactive init: %v\n%s", err, out.String())
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Host != "127.0.0.1" {
		t.Errorf("host = %q, want the flag value the wizard kept as its default", cfg.Host)
	}
	if cfg.Port != 443 {
		t.Errorf("port = %d, want the 443 default", cfg.Port)
	}
	if cfg.Bind != "0.0.0.0" {
		t.Errorf("bind = %q, want 0.0.0.0", cfg.Bind)
	}
	if cfg.DefaultProtocol != "" {
		t.Errorf("protocol = %q, want \"\" (all five listen, clients auto-ladder)", cfg.DefaultProtocol)
	}
	if cfg.MaxSessions != config.DefaultMaxSessions ||
		cfg.MaxConnections != config.DefaultMaxConnections ||
		cfg.MaxConnectionsPerIP != config.DefaultMaxConnectionsPerIP ||
		cfg.MaxHandshakes != config.DefaultMaxHandshakes {
		t.Errorf("limits = %d/%d/%d/%d, want defaults", cfg.MaxSessions,
			cfg.MaxConnections, cfg.MaxConnectionsPerIP, cfg.MaxHandshakes)
	}
}

// -i is an alias for --interactive and must take the same path.
func TestInitInteractiveShortAlias(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	in := strings.NewReader(strings.Repeat("\n", 16))
	var out bytes.Buffer
	if err := run([]string{
		"init", "--data-dir", dir, "--host", "127.0.0.1", "-i", "--gen-passphrase",
	}, in, &out); err != nil {
		t.Fatalf("-i init: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json")); err != nil {
		t.Fatalf("config not written: %v", err)
	}
}

// A wizard answer must beat the flag default: typing a different domain at
// the prompt is what ends up in the config.
func TestInitInteractiveAnswerBeatsFlag(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	// data-dir(newline) then the domain answer, then newlines for the rest.
	in := strings.NewReader("\nedge.example.com\n" + strings.Repeat("\n", 14))
	var out bytes.Buffer
	if err := run([]string{
		"init", "--data-dir", dir, "--host", "flag.example.com", "--interactive", "--gen-passphrase",
	}, in, &out); err != nil {
		t.Fatalf("interactive init: %v\n%s", err, out.String())
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Host != "edge.example.com" {
		t.Errorf("host = %q, want the wizard answer to win over the flag", cfg.Host)
	}
}

// A public IP reaches the config, which is what the client later dials.
func TestInitStoresIPAndReverseProxy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	var out bytes.Buffer
	if err := run([]string{
		"init", "--data-dir", dir, "--host", "edge.example.com", "--ip", "203.0.113.7",
		"--reverse-proxy", "--gen-passphrase",
	}, &bytes.Buffer{}, &out); err != nil {
		t.Fatalf("init: %v\n%s", err, out.String())
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.IP != "203.0.113.7" {
		t.Errorf("ip = %q, want 203.0.113.7", cfg.IP)
	}
	if !cfg.ReverseProxy {
		t.Error("reverse_proxy = false, want true")
	}
}
