package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func initDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := initDir(t)
	s := &Server{Host: "vps.example.com", Port: 8443,
		Authorized: []Device{{Name: "laptop", Serial: "aa", TlsPub: []byte{1, 2}, NoisePub: []byte{3, 4}, EnrolledAt: time.Now().UTC()}}}
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "vps.example.com" || got.Port != 8443 {
		t.Fatalf("%+v", got)
	}
	if len(got.Authorized) != 1 || got.Authorized[0].Name != "laptop" || !bytes.Equal(got.Authorized[0].TlsPub, []byte{1, 2}) {
		t.Fatalf("authorized: %+v", got.Authorized)
	}
}

func TestDefaults(t *testing.T) {
	dir := initDir(t)
	if err := (&Server{Host: "h"}).Save(dir); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.DefaultProtocol != "tcp" || s.Port != 443 ||
		s.Bind != "0.0.0.0" || s.HandshakeSec != 5 || s.IdleSec != 600 ||
		s.MaxSessions != DefaultMaxSessions || s.MaxConnections != DefaultMaxConnections ||
		s.MaxConnectionsPerIP != DefaultMaxConnectionsPerIP || s.MaxHandshakes != DefaultMaxHandshakes ||
		s.MaxTransferBytes != 10<<30 {
		t.Fatalf("defaults: %+v", s)
	}
	if s.EnrollmentClosed {
		t.Fatal("enrollment must default to open")
	}
}

func TestCustomLimitsRoundTrip(t *testing.T) {
	dir := initDir(t)
	s := &Server{Host: "h", MaxSessions: 2, MaxConnections: 64,
		MaxConnectionsPerIP: 8, MaxHandshakes: 32}
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.MaxSessions != 2 || got.MaxConnections != 64 ||
		got.MaxConnectionsPerIP != 8 || got.MaxHandshakes != 32 {
		t.Fatalf("limits: %+v", got)
	}
}

func TestNegativeLimitsRejected(t *testing.T) {
	dir := initDir(t)
	if err := (&Server{Host: "h", MaxConnections: -1}).Save(dir); err == nil ||
		!strings.Contains(err.Error(), "max_connections must be positive") {
		t.Fatalf("Save got %v", err)
	}
	b := []byte(`{"host":"h","max_handshakes":-1}`)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "max_handshakes must be positive") {
		t.Fatalf("Load got %v", err)
	}
}

func TestLoadMissingConfig(t *testing.T) {
	dir := initDir(t)
	_, err := Load(dir)
	if err == nil || err.Error() != "config not found — run vpsctld init" {
		t.Fatalf("got %v", err)
	}
}

func TestVerifierNonReversible(t *testing.T) {
	dir := initDir(t)
	pw := "correct horse battery staple"
	salt := []byte("0123456789abcdef0123456789abcdef")
	if err := (&Server{Host: "h", Salt: salt}).Save(dir); err != nil {
		t.Fatal(err)
	}
	if err := WriteVerifier(dir, pw); err != nil {
		t.Fatal(err)
	}
	v, err := LoadVerifier(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != 32 {
		t.Fatalf("verifier len %d", len(v))
	}
	if bytes.Contains(v, []byte(pw)) || bytes.Equal(v, []byte(pw)) {
		t.Fatal("passphrase recoverable from verifier")
	}
	st, _ := os.Stat(filepath.Join(dir, "keys", "verifier"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("verifier perm %o", st.Mode().Perm())
	}
	// tampered verifier
	if err := os.WriteFile(filepath.Join(dir, "keys", "verifier"), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadVerifier(dir); err == nil || !strings.Contains(err.Error(), "verifier missing or corrupt") {
		t.Fatalf("got %v", err)
	}
}

func TestCheckPerms(t *testing.T) {
	dir := initDir(t)
	if err := (&Server{Host: "h"}).Save(dir); err != nil {
		t.Fatal(err)
	}
	if err := CheckPerms(dir); err != nil {
		t.Fatalf("clean dir rejected: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckPerms(dir); err == nil || err.Error() != "dataDir permissions too open — must be 0700 root-owned" {
		t.Fatalf("got %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "keys", "ca.key")
	if err := os.WriteFile(p, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := CheckPerms(dir)
	if err == nil || !strings.Contains(err.Error(), "insecure permissions on ") || !strings.Contains(err.Error(), "run chmod 600") {
		t.Fatalf("got %v", err)
	}
	// Load runs CheckPerms first
	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted insecure key perms")
	}
}

func TestAddDeviceRules(t *testing.T) {
	s := &Server{}
	if err := s.AddDevice(Device{Name: "laptop", Serial: "aa", TlsPub: []byte{1}, NoisePub: []byte{9}}); err != nil {
		t.Fatal(err)
	}
	// same key → idempotent replace with new serial
	if err := s.AddDevice(Device{Name: "laptop", Serial: "bb", TlsPub: []byte{1}, NoisePub: []byte{9}}); err != nil {
		t.Fatalf("same-key re-enroll rejected: %v", err)
	}
	if len(s.Authorized) != 1 || s.Authorized[0].Serial != "bb" {
		t.Fatalf("%+v", s.Authorized)
	}
	// same name, different key → refuse (M4)
	err := s.AddDevice(Device{Name: "laptop", Serial: "cc", TlsPub: []byte{2}})
	if err == nil || err.Error() != "device name already enrolled" {
		t.Fatalf("got %v", err)
	}
	// different name → fine
	if err := s.AddDevice(Device{Name: "desktop", Serial: "dd", TlsPub: []byte{3}}); err != nil {
		t.Fatal(err)
	}
}

func TestRevoke(t *testing.T) {
	s := &Server{Authorized: []Device{{Name: "laptop", Serial: "aa", TlsPub: []byte{1}}}}
	if err := s.Revoke("laptop"); err != nil {
		t.Fatal(err)
	}
	if len(s.Authorized) != 0 {
		t.Fatal("not removed")
	}
	err := s.Revoke("ghost")
	if err == nil || err.Error() != `no device named "ghost"` {
		t.Fatalf("got %v", err)
	}
}

func TestIsAuthorizedSPKIPin(t *testing.T) {
	s := &Server{Authorized: []Device{{Name: "laptop", Serial: "aa", TlsPub: []byte{1, 2, 3}}}}
	if !s.IsAuthorized("aa", []byte{1, 2, 3}) {
		t.Fatal("serial+key rejected")
	}
	// C1: allowlisted serial with wrong key must be rejected
	if s.IsAuthorized("aa", []byte{9, 9, 9}) {
		t.Fatal("wrong key accepted for allowlisted serial")
	}
	if s.IsAuthorized("deadbeef", []byte{1, 2, 3}) {
		t.Fatal("unknown serial accepted")
	}
	if s.IsAuthorized("", []byte{1}) {
		t.Fatal("empty serial accepted")
	}
}

func TestHasNoisePeer(t *testing.T) {
	var pub [32]byte
	pub[0] = 7
	s := &Server{Authorized: []Device{{Name: "d", Serial: "s", TlsPub: []byte{1}, NoisePub: pub[:]}}}
	if !s.HasNoisePeer(pub) {
		t.Fatal("allowlisted noise key rejected")
	}
	var other [32]byte
	other[0] = 8
	if s.HasNoisePeer(other) {
		t.Fatal("unknown noise key accepted")
	}
}

func TestModifyReadModifyWrite(t *testing.T) {
	dir := initDir(t)
	if err := (&Server{Host: "h", Authorized: []Device{{Name: "a", Serial: "s1", TlsPub: []byte{1}}}}).Save(dir); err != nil {
		t.Fatal(err)
	}
	// two concurrent modifications must both land (no lost update)
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		i := i
		go func() {
			done <- Modify(dir, func(s *Server) error {
				return s.AddDevice(Device{Name: string(rune('b' + i)), Serial: string(rune('x' + i)), TlsPub: []byte{byte(2 + i)}})
			})
		}()
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Authorized) != 3 {
		t.Fatalf("lost update: %d devices, want 3", len(s.Authorized))
	}
}

func TestValidateWSPath(t *testing.T) {
	for _, ok := range []string{"/ws", "/", "/edge/ws", "/a-b_c.1"} {
		if err := ValidateWSPath(ok); err != nil {
			t.Errorf("ValidateWSPath(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "ws", "/a b", "/a?b", "/a#b", "/a\\b", "/" + strings.Repeat("x", 128)} {
		if err := ValidateWSPath(bad); err == nil {
			t.Errorf("ValidateWSPath(%q) = nil, want error", bad)
		}
	}
}
