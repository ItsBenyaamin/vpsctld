package client

import (
	"bytes"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if err := <-serveErr; !errors.Is(err, codeAttemptsErr()) {
		t.Fatalf("serve: want codeAttemptsErr, got %v", err)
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
