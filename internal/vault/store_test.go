package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func testProfile() Profile {
	return Profile{
		ID:               "p1",
		Name:             "web",
		Host:             "example.com",
		Port:             8443,
		ServerVerifyCA:   []byte{0x30, 0x82},
		DeviceKey:        []byte{0x01, 0x02, 0x03},
		DeviceCert:       []byte{0x30, 0x81},
		NoiseClientPriv:  []byte{0xaa, 0xbb},
		NoiseServerPub:   []byte{0xcc, 0xdd},
		Passphrase:       []byte("conn-passphrase"),
		Salt:             bytes.Repeat([]byte{7}, 16),
		AuthorizedSerial: "42",
		UpdatedAt:        time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC),
	}
}

func marshalData(t *testing.T, d *Data) []byte {
	t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// create→save→close→open round-trip preserves data byte-for-byte.
func TestVaultRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Data().Profiles = append(s.Data().Profiles, testProfile())
	s.Data().Settings.DefaultProfile = "p1"
	s.Data().Sessions = append(s.Data().Sessions, SessionRec{
		ID: "s1", ProfileID: "p1", Kind: "run", Name: "uptime",
		CreatedAt:  time.Date(2026, 10, 9, 12, 30, 0, 0, time.UTC),
		Transcript: []byte("load average: 0.1\n"), ExitCode: 0,
	})
	want := marshalData(t, s.Data())
	if err := s.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	s.Close()

	// Save leaves no .tmp
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Save left a .tmp file: %v", err)
	}
	// Close removes the lock
	if _, err := os.Stat(path + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Close left the lockfile: %v", err)
	}

	s2, err := Open(path, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s2.Close()
	got := marshalData(t, s2.Data())
	if !bytes.Equal(want, got) {
		t.Fatalf("round-trip mismatch:\nwant %s\ngot  %s", want, got)
	}
}

func TestOpenWrongPasswordExact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "right")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Close()
	_, err = Open(path, "wrong")
	if err == nil || err.Error() != "wrong password" {
		t.Fatalf("want exact %q, got %v", "wrong password", err)
	}
}

func TestChangePassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "old")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Data().Profiles = append(s.Data().Profiles, testProfile())
	if err := s.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	want := marshalData(t, s.Data())
	if err := s.ChangePassword("new"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if err := s.ChangePassword(""); err == nil {
		t.Fatal("empty password should be rejected")
	}
	s.Close()

	if _, err := Open(path, "old"); err == nil {
		t.Fatal("old password should no longer open the vault")
	}
	s2, err := Open(path, "new")
	if err != nil {
		t.Fatalf("Open with new password: %v", err)
	}
	defer s2.Close()
	if got := marshalData(t, s2.Data()); !bytes.Equal(want, got) {
		t.Fatalf("data mismatch after re-key:\nwant %s\ngot  %s", want, got)
	}
}

func TestTamperedCiphertext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "pw")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Close()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 0xff // flip last ciphertext bit (GCM tag lives at the end)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Open(path, "pw")
	if err == nil || err.Error() != "vault corrupted" {
		t.Fatalf("want exact %q, got %v", "vault corrupted", err)
	}
}

func TestUnsupportedVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "pw")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Close()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[4] = 2 // version byte
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Open(path, "pw")
	if err == nil || err.Error() != "unsupported vault version" {
		t.Fatalf("want exact %q, got %v", "unsupported vault version", err)
	}
}

func TestCreateOnExistingFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "pw")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Close()
	if _, err := Create(path, "pw2"); !errors.Is(err, ErrExists) {
		t.Fatalf("want ErrExists, got %v", err)
	}
}

func TestPermsTooOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits")
	}
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "pw")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Close()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Open(path, "pw")
	want := "vault permissions too open — run chmod 600 " + strconv.Quote(path)
	if err == nil || err.Error() != want {
		t.Fatalf("want exact %q, got %v", want, err)
	}
}

func TestSecondOpenRejectedAndLockStaleBroken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "pw")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Held: a second Open must be refused before any KDF work.
	if _, err := Open(path, "pw"); !errors.Is(err, ErrLocked) {
		t.Fatalf("want ErrLocked while held, got %v", err)
	}
	s.Close()

	// Stale lock (dead PID) must be broken, not wedge the vault forever.
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(path+".lock", []byte("999999999\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		s2, err := Open(path, "pw")
		if err != nil {
			t.Fatalf("Open with stale lock: %v", err)
		}
		s2.Close()
	}
}

func TestBcryptCostIs12(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "pw")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Close()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, bcHash, _, _, err := parseHeader(b)
	if err != nil {
		t.Fatalf("parseHeader: %v", err)
	}
	cost, err := bcrypt.Cost(bcHash)
	if err != nil {
		t.Fatalf("bcrypt.Cost: %v", err)
	}
	if cost != 12 {
		t.Fatalf("bcrypt cost = %d, want 12", cost)
	}
}

// Every save samples a fresh nonce; reopening (or rolling the file back)
// must never repeat one.
func TestNonceFreshOnEverySave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	s, err := Create(path, "pw")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	nonces := func() []byte {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _, nonce, _, err := parseHeader(b)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), nonce...)
	}
	seen := map[string]bool{string(nonces()): true}
	for i := 0; i < 3; i++ {
		s.Data().Settings.DownloadDir = string(rune('a' + i))
		if err := s.Save(); err != nil {
			t.Fatalf("Save: %v", err)
		}
		n := nonces()
		if seen[string(n)] {
			t.Fatalf("nonce reused after save %d", i)
		}
		seen[string(n)] = true
	}
	// Reopen: a fresh nonce, not a resumed counter value.
	s.Close()
	s2, err := Open(path, "pw")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s2.Close()
	if err := s2.Save(); err != nil {
		t.Fatalf("Save after reopen: %v", err)
	}
	n := nonces()
	if seen[string(n)] {
		t.Fatal("nonce reused after reopen")
	}
}

func TestEmptyVaultPasswordRejected(t *testing.T) {
	if _, err := Create(filepath.Join(t.TempDir(), "vault.vpv"), ""); err == nil {
		t.Fatal("empty vault password accepted")
	}
}

// Long passphrases are SHA-512-prehashed before bcrypt (spec §4.9) — never
// silently truncated at 72 bytes.
func TestLongPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.vpv")
	pw := string(bytes.Repeat([]byte("x"), 200))
	s, err := Create(path, pw)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Close()
	s2, err := Open(path, pw)
	if err != nil {
		t.Fatalf("Open with long passphrase: %v", err)
	}
	s2.Close()
	if _, err := Open(path, pw+"y"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("want ErrWrongPassword for near-miss long passphrase, got %v", err)
	}
}
