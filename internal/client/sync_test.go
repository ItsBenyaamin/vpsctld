package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/vault"
)

func TestGenCode(t *testing.T) {
	c1, err := GenCode()
	if err != nil {
		t.Fatal(err)
	}
	if len(c1) != 32 {
		t.Fatalf("want 32 hex chars, got %d", len(c1))
	}
	for _, r := range c1 {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Fatalf("non-hex rune %q in %q", r, c1)
		}
	}
	c2, err := GenCode()
	if err != nil {
		t.Fatal(err)
	}
	if c1 == c2 {
		t.Fatal("two codes identical")
	}
	if got := FormatCode(c1); got != strings.Join(splitEvery4(c1), " ") {
		t.Fatalf("FormatCode = %q", got)
	}
}

func splitEvery4(s string) []string {
	var out []string
	for i := 0; i < len(s); i += 4 {
		out = append(out, s[i:min(i+4, len(s))])
	}
	return out
}

func TestMergeTable(t *testing.T) {
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	prof := func(id string, upd time.Time) vault.Profile {
		return vault.Profile{ID: id, Name: id, UpdatedAt: upd}
	}
	sess := func(id string, upd time.Time, tr []byte) vault.SessionRec {
		return vault.SessionRec{ID: id, UpdatedAt: upd, Transcript: tr}
	}

	t.Run("conflict newer wins", func(t *testing.T) {
		a := vault.Data{Profiles: []vault.Profile{prof("p1", now.Add(-time.Hour))}}
		b := vault.Data{Profiles: []vault.Profile{prof("p1", now)}}
		m := Merge(a, b, now)
		if len(m.Profiles) != 1 || !m.Profiles[0].UpdatedAt.Equal(now) {
			t.Fatalf("want b's newer profile, got %+v", m.Profiles)
		}
	})

	t.Run("future timestamp clamped does not overwrite", func(t *testing.T) {
		a := vault.Data{Profiles: []vault.Profile{prof("p1", now)}}
		b := vault.Data{Profiles: []vault.Profile{prof("p1", now.AddDate(1, 0, 0))}}
		m := Merge(a, b, now)
		if !m.Profiles[0].UpdatedAt.Equal(now) {
			t.Fatalf("clamped future stamp must not win: %+v", m.Profiles[0])
		}
	})

	t.Run("session union", func(t *testing.T) {
		a := vault.Data{Sessions: []vault.SessionRec{sess("s1", now, []byte("a"))}}
		b := vault.Data{Sessions: []vault.SessionRec{sess("s2", now, []byte("b"))}}
		m := Merge(a, b, now)
		if len(m.Sessions) != 2 {
			t.Fatalf("want union of 2, got %d", len(m.Sessions))
		}
	})

	t.Run("no lost transcripts", func(t *testing.T) {
		a := vault.Data{Sessions: []vault.SessionRec{sess("s1", now, []byte("hello "))}}
		b := vault.Data{Sessions: []vault.SessionRec{sess("s1", now.Add(time.Minute), []byte("hello world"))}}
		m := Merge(a, b, now)
		if len(m.Sessions) != 1 {
			t.Fatalf("want 1 session, got %d", len(m.Sessions))
		}
		tr := m.Sessions[0].Transcript
		if !bytes.Contains(tr, []byte("hello ")) || !bytes.Contains(tr, []byte("world")) {
			t.Fatalf("transcript lost bytes: %q", tr)
		}
	})

	t.Run("command union and tombstone", func(t *testing.T) {
		cmd := func(id string, upd time.Time, deleted bool) vault.Command {
			return vault.Command{ID: id, Name: id, UpdatedAt: upd, Deleted: deleted}
		}
		a := vault.Data{Commands: []vault.Command{cmd("c1", now, false), cmd("c2", now, false)}}
		b := vault.Data{Commands: []vault.Command{cmd("c2", now.Add(time.Minute), true), cmd("c3", now, false)}}
		m := Merge(a, b, now)
		if len(m.Commands) != 3 {
			t.Fatalf("want 3 commands, got %d: %+v", len(m.Commands), m.Commands)
		}
		for _, c := range m.Commands {
			if c.ID == "c2" && !c.Deleted {
				t.Fatalf("newer tombstone must win: %+v", c)
			}
		}
	})

	t.Run("settings later wins", func(t *testing.T) {
		a := vault.Data{Settings: vault.Settings{DownloadDir: "/a", UpdatedAt: now}}
		b := vault.Data{Settings: vault.Settings{DownloadDir: "/b", UpdatedAt: now.Add(-time.Hour)}}
		if got := Merge(a, b, now).Settings.DownloadDir; got != "/a" {
			t.Fatalf("want a's newer settings, got %q", got)
		}
		b.Settings.UpdatedAt = now.Add(2 * time.Minute)
		if got := Merge(a, b, now).Settings.DownloadDir; got != "/b" {
			t.Fatalf("want b's newer settings, got %q", got)
		}
	})
}

func TestDiffOfCommands(t *testing.T) {
	now := time.Now()
	local := &vault.Data{Commands: []vault.Command{
		{ID: "c1", Name: "restart", UpdatedAt: now},
		{ID: "c2", Name: "gone", Deleted: true, UpdatedAt: now},
	}}
	remote := &vault.Data{Commands: []vault.Command{
		{ID: "c1", Name: "restart", UpdatedAt: now.Add(time.Minute)},
		{ID: "c2", Name: "gone", UpdatedAt: now},
		{ID: "c3", Name: "logs", UpdatedAt: now},
	}}
	d := DiffOf(local, remote)
	if d.CommandsAdded != 1 || d.CommandsUpdated != 1 {
		t.Fatalf("diff = %+v", d)
	}
	found := false
	for _, detail := range d.Details {
		if detail == "command added: logs" {
			found = true
		}
	}
	if !found {
		t.Fatalf("details missing command added: %v", d.Details)
	}
}

// S5: DiffOf names changed fields and warns on security-critical ones
// (never printing secret values), even when timestamps agree.
func TestDiffOfSecurityFieldChanges(t *testing.T) {
	now := time.Now()
	local := &vault.Data{
		Profiles: []vault.Profile{{
			ID: "p1", Name: "web1", Host: "old.example.com", IP: "203.0.113.7",
			ServerVerifyCA: []byte("ca-old"), DeviceCert: []byte("cert-old"),
			NoiseServerPub: []byte("noise-old"), Passphrase: []byte("pw-old"),
			Salt: []byte("salt-old"), UpdatedAt: now,
		}},
		Settings: vault.Settings{DoHURL: "https://8.8.8.8/dns-query", ECH: "auto", UpdatedAt: now},
	}
	remote := &vault.Data{
		Profiles: []vault.Profile{{
			ID: "p1", Name: "web1", Host: "evil.example.com", IP: "203.0.113.7",
			DialHostOverride: "198.51.100.9",
			ServerVerifyCA:   []byte("ca-NEW"),
			DeviceCert:       []byte("cert-old"), // unchanged
			NoiseServerPub:   []byte("noise-NEW"),
			NoiseClientPriv:  []byte("priv-NEW"),
			Passphrase:       []byte("pw-NEW"),
			Salt:             []byte("salt-old"), // unchanged
			UpdatedAt:        now,                // same timestamp on purpose
		}},
		Settings: vault.Settings{DoHURL: "https://9.9.9.9/dns-query", ECH: "off", UpdatedAt: now},
	}
	d := DiffOf(local, remote)
	if d.ProfilesUpdated != 1 {
		t.Fatalf("ProfilesUpdated = %d, want 1 (field change despite equal ts)", d.ProfilesUpdated)
	}
	joined := strings.Join(d.Details, "\n")
	for _, want := range []string{
		"profile updated: web1 (changed: host, dial_host, server_verify_ca, noise_client_priv, noise_server_pub, passphrase)",
		"WARNING: profile web1: host changed",
		"WARNING: profile web1: dial_host changed",
		"WARNING: profile web1: server_verify_ca changed",
		"WARNING: profile web1: noise_server_pub changed",
		"WARNING: profile web1: noise_client_priv changed",
		"WARNING: profile web1: passphrase changed",
		"settings updated: (changed: doh_url, ech)",
		"WARNING: settings: doh_url changed",
		"WARNING: settings: ech changed",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("details missing %q:\n%s", want, joined)
		}
	}
	// Secret values must never appear in diff output.
	for _, secret := range []string{"ca-NEW", "ca-old", "pw-NEW", "pw-old", "priv-NEW", "noise-NEW", "evil.example.com", "198.51.100.9"} {
		// Host/dial values are identifiers, not secrets — but the diff
		// names fields only, so even those stay out.
		if strings.Contains(joined, secret) {
			t.Fatalf("details leaked value %q:\n%s", secret, joined)
		}
	}
	// Unchanged remote → empty diff (no phantom warnings).
	same := DiffOf(local, local)
	if len(same.Details) != 0 {
		t.Fatalf("identical vaults diffed: %v", same.Details)
	}
}

// M3/S4: a peer that accepts then stays silent must not park SyncServe
// past its window — the accepted conn carries the serve deadline.
func TestSyncServeSilentConnTimesOut(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	code, err := GenCode()
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() {
		_, err := SyncServe(l, code, vault.Data{}, 150*time.Millisecond)
		serveErr <- err
	}()
	conn, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Say nothing: the PSKStream handshake must die at the window.
	select {
	case err := <-serveErr:
		if err == nil {
			t.Fatal("silent serve must not succeed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SyncServe parked on a silent conn past its timeout")
	}
}

// M3/S4: SyncJoin against a silent serve fails at syncJoinTimeout
// instead of blocking forever in handshake/decode.
func TestSyncJoinSilentServerTimesOut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(10 * time.Second) // silent: never handshakes
	}()
	old := syncJoinTimeout
	syncJoinTimeout = 200 * time.Millisecond
	t.Cleanup(func() { syncJoinTimeout = old })

	var local vault.Data
	start := time.Now()
	_, _, err = SyncJoin(ln.Addr().String(), "00000000000000000000000000000000", &local)
	if err == nil {
		t.Fatal("join against silent server must fail")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("join took %v against silent server, want ~200ms timeout", time.Since(start))
	}
}

func TestSyncHappyPath(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	code, err := GenCode()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	served := vault.Data{
		Profiles: []vault.Profile{{ID: "p1", Name: "web1", Host: "10.0.0.5", UpdatedAt: now}},
		Sessions: []vault.SessionRec{{ID: "s1", Name: "boot", UpdatedAt: now, Transcript: []byte("ok\n")}},
	}
	serveErr := make(chan error, 1)
	go func() {
		_, err := SyncServe(l, code, served, time.Minute)
		serveErr <- err
	}()

	local := vault.Data{Profiles: []vault.Profile{{ID: "p2", Name: "db1", UpdatedAt: now}}}
	remote, diff, err := SyncJoin(l.Addr().String(), code, &local)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-serveErr; err != nil {
		t.Fatalf("serve: %v", err)
	}
	if len(remote.Profiles) != 1 || remote.Profiles[0].ID != "p1" {
		t.Fatalf("remote = %+v", remote.Profiles)
	}
	if diff.ProfilesAdded != 1 || diff.SessionsAdded != 1 {
		t.Fatalf("diff = %+v", diff)
	}
	m := Merge(local, remote, time.Now())
	if len(m.Profiles) != 2 || len(m.Sessions) != 1 {
		t.Fatalf("merged = %+v", m)
	}
	// SyncJoin must not mutate local (confirm/merge is the caller's job).
	if len(local.Profiles) != 1 || local.Profiles[0].ID != "p2" {
		t.Fatalf("local mutated: %+v", local.Profiles)
	}
}

func TestSyncWrongCodeThreeAttempts(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	code, err := GenCode()
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() {
		_, err := SyncServe(l, code, vault.Data{}, time.Minute)
		serveErr <- err
	}()

	var local vault.Data
	for i := 0; i < 3; i++ {
		_, _, err := SyncJoin(l.Addr().String(), "00000000000000000000000000000000", &local)
		if err == nil || !strings.Contains(err.Error(), "pairing failed (wrong code or expired)") {
			t.Fatalf("attempt %d: want pairing-failed error, got %v", i, err)
		}
	}
	if err := <-serveErr; !errors.Is(err, errPairing) {
		t.Fatalf("serve: want errPairing, got %v", err)
	}
	// listener closed after 3 failures — further joins still fail cleanly.
	_, _, err = SyncJoin(l.Addr().String(), code, &local)
	if err == nil || !strings.Contains(err.Error(), "pairing failed (wrong code or expired)") {
		t.Fatalf("post-close join: %v", err)
	}
}

func TestSyncSingleUse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	code, err := GenCode()
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() {
		_, err := SyncServe(l, code, vault.Data{}, time.Minute)
		serveErr <- err
	}()
	var local vault.Data
	if _, _, err := SyncJoin(l.Addr().String(), code, &local); err != nil {
		t.Fatalf("first join: %v", err)
	}
	if err := <-serveErr; err != nil {
		t.Fatalf("serve: %v", err)
	}
	_, _, err = SyncJoin(l.Addr().String(), code, &local)
	if err == nil || !strings.Contains(err.Error(), "pairing failed (wrong code or expired)") {
		t.Fatalf("second join: want pairing-failed, got %v", err)
	}
}

func TestSyncTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	code, err := GenCode()
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() {
		_, err := SyncServe(l, code, vault.Data{}, 50*time.Millisecond)
		serveErr <- err
	}()
	err = <-serveErr
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("want expired error, got %v", err)
	}
}

// Join deadlines are idle after the handshake: a serve that trickles the
// payload (each gap well under syncJoinTimeout, the total well over it)
// must succeed where an absolute deadline would have killed the decode.
func TestSyncJoinTrickleServerSucceeds(t *testing.T) {
	old := syncJoinTimeout
	syncJoinTimeout = 700 * time.Millisecond
	t.Cleanup(func() { syncJoinTimeout = old })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	code, err := GenCode()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(syncPayload{
		Data:   vault.Data{Profiles: []vault.Profile{{ID: "p1", Name: "web1", Host: "10.0.0.5", UpdatedAt: time.Now()}}},
		SentAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		stream, err := noiseconn.PSKStream(c, syncPSK(code), false)
		if err != nil {
			return
		}
		defer stream.Close()
		// Trickle: 32-byte writes every 180ms — gaps under the 700ms
		// idle window, total duration over it. (Window/gaps are wide
		// enough that the Argon2 handshake itself fits comfortably,
		// including under -race.)
		for off := 0; off < len(payload); off += 32 {
			end := min(off+32, len(payload))
			if _, err := stream.Write(payload[off:end]); err != nil {
				return
			}
			time.Sleep(180 * time.Millisecond)
		}
	}()

	var local vault.Data
	start := time.Now()
	remote, _, err := SyncJoin(ln.Addr().String(), code, &local)
	if err != nil {
		t.Fatalf("trickle join: %v", err)
	}
	if elapsed := time.Since(start); elapsed <= syncJoinTimeout {
		t.Fatalf("join took %v, want longer than the idle window (test must exceed an absolute deadline)", elapsed)
	}
	if len(remote.Profiles) != 1 || remote.Profiles[0].ID != "p1" {
		t.Fatalf("remote = %+v", remote.Profiles)
	}
}

func TestSyncLockedVaultRefusedBeforeServing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	s, err := vault.Create(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// The serve CLI unlocks first; a held lockfile refuses before any listen.
	if _, err := vault.Open(path, "pw"); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("want ErrLocked, got %v", err)
	}
}
