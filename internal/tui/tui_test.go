package tui

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/exp/teatest"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/vault"
)

const testPass = "correct horse"

// testEnrollPass is the passphrase the test enroll files are encrypted with.
const testEnrollPass = "correct horse battery staple"

// newTestVault creates an encrypted vault in a temp dir, optionally mutated
// before sealing, and returns its path (lock released).
func newTestVault(t *testing.T, mutate func(*vault.Data)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.vps")
	st, err := vault.Create(path, testPass)
	if err != nil {
		t.Fatalf("create vault: %v", err)
	}
	if mutate != nil {
		mutate(st.Data())
		if err := st.Save(); err != nil {
			t.Fatalf("save vault: %v", err)
		}
	}
	st.Close()
	return path
}

func newTestModel(t *testing.T, path string) (*teatest.TestModel, *model) {
	t.Helper()
	m := newModel(path)
	tm := teatest.NewTestModel(t, m, teatest.WithInitialTermSize(100, 30))
	t.Cleanup(func() { _ = tm.Quit() })
	return tm, m
}

func boot(t *testing.T, tm *teatest.TestModel) {
	t.Helper()
	tm.Type(testPass)
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter})
	// Wait for the LAST home item — one frame delivers the whole menu, and
	// Output() is a consuming reader (plan T20 note). bcrypt cost 12 under
	// -race can exceed 3s, hence 5s.
	teatest.WaitFor(t, tm.Output(), func(b []byte) bool {
		return bytes.Contains(b, []byte("Quit"))
	}, teatest.WithDuration(5*time.Second))
}

func waitFor(t *testing.T, tm *teatest.TestModel, substr string) {
	t.Helper()
	teatest.WaitFor(t, tm.Output(), func(b []byte) bool {
		return bytes.Contains(b, []byte(substr))
	}, teatest.WithDuration(5*time.Second))
}

func TestBootWrongPassword(t *testing.T) {
	path := newTestVault(t, nil)
	tm, _ := newTestModel(t, path)
	tm.Type("nope")
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter})
	waitFor(t, tm, "wrong password")
}

func TestBootCorrectPasswordShowsHome(t *testing.T) {
	path := newTestVault(t, nil)
	tm, _ := newTestModel(t, path)
	// boot waits for "Quit" (last sidebar item) — the same frame contains
	// the whole sidebar, which is what this test asserts.
	boot(t, tm)
}

func TestNavSettingsThenEscBackHome(t *testing.T) {
	path := newTestVault(t, nil)
	tm, _ := newTestModel(t, path)
	boot(t, tm)
	tm.Type("7")
	waitFor(t, tm, "Download directory")
	tm.Send(tea.KeyMsg{Type: tea.KeyEsc})
	tm.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
	fm := tm.FinalModel(t, teatest.WithFinalTimeout(2*time.Second))
	m, ok := fm.(*model)
	if !ok {
		t.Fatalf("final model is %T, want *model", fm)
	}
	if m.page != pageHome {
		t.Fatalf("page = %v, want home after esc from settings", m.page)
	}
}

// TestSettingsDNSEditSaves: the DNS / DoH page cycles the mode and ECH,
// persists text fields, and refuses a plaintext endpoint.
func TestSettingsDNSEditSaves(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{ID: "vps", Name: "vps", Host: "example.com", Port: 8443}}
		d.Settings.DefaultProfile = "vps"
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m.store = st
	m.page = pageSettings
	m.contentFocused = true
	m.beginSettings()

	// Settings → DNS / DoH (menu index 1).
	m.settings.menu.cursor = 1
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.settings.step != settingsDNS {
		t.Fatalf("step = %d, want settingsDNS", m.settings.step)
	}

	// Mode: auto → doh.
	m.settings.dns.cursor = 0
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got := m.store.Data().Settings.DNSMode; got != "doh" {
		t.Fatalf("DNS mode = %q, want doh", got)
	}

	// URL: a valid endpoint persists.
	m.settings.dns.cursor = 1
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.settings.step != settingsDNSField {
		t.Fatalf("step = %d, want settingsDNSField", m.settings.step)
	}
	m.settings.input.SetValue("https://dns.example/dns-query")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got := m.store.Data().Settings.DoHURL; got != "https://dns.example/dns-query" {
		t.Fatalf("DoH URL = %q", got)
	}

	// A plaintext endpoint is refused and does not overwrite the saved one.
	m.settings.dns.cursor = 1
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m.settings.input.SetValue("http://plain.example/dns-query")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.settings.step != settingsDNSField || m.settings.err == "" {
		t.Fatalf("plaintext URL: step=%d err=%q, want refused", m.settings.step, m.settings.err)
	}
	if got := m.store.Data().Settings.DoHURL; got != "https://dns.example/dns-query" {
		t.Fatalf("failed save overwrote URL with %q", got)
	}
	m.settings.input.SetValue("https://dns.example/dns-query")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})

	// ECH: auto → on.
	m.settings.dns.cursor = 5
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got := m.store.Data().Settings.ECH; got != "on" {
		t.Fatalf("ECH = %q, want on", got)
	}
}

// download_dir is the one editable setting; enter saves it to the vault.
func TestSettingsDownloadDirSaves(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{
			ID: "vps", Name: "vps", Host: "example.com", Port: 8443,
		}}
		d.Settings.DefaultProfile = "vps"
		d.Settings.DownloadDir = "/tmp/dl"
	})
	tm, _ := newTestModel(t, path)
	boot(t, tm)
	tm.Type("7")
	tm.Send(tea.KeyMsg{Type: tea.KeyDown})
	tm.Send(tea.KeyMsg{Type: tea.KeyDown})
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter})
	waitFor(t, tm, "/tmp/dl")
	// Overwrite the field and save.
	for i := 0; i < len("/tmp/dl"); i++ {
		tm.Send(tea.KeyMsg{Type: tea.KeyBackspace})
	}
	tm.Type("/tmp/newdl")
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter})
	waitFor(t, tm, "settings saved")
	tm.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
	tm.WaitFinished(t, teatest.WithFinalTimeout(2*time.Second))

	tm2, _ := newTestModel(t, path)
	boot(t, tm2)
	tm2.Type("7")
	tm2.Send(tea.KeyMsg{Type: tea.KeyDown})
	tm2.Send(tea.KeyMsg{Type: tea.KeyDown})
	tm2.Send(tea.KeyMsg{Type: tea.KeyEnter})
	waitFor(t, tm2, "/tmp/newdl")
}

func TestSessionsListAndFilter(t *testing.T) {
	now := time.Now().UTC()
	path := newTestVault(t, func(d *vault.Data) {
		d.Sessions = []vault.SessionRec{
			{ID: "1", Name: "alpha-backup", Kind: "run",
				CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour)},
			{ID: "2", Name: "beta-run", Kind: "shell",
				CreatedAt: now, UpdatedAt: now},
		}
	})
	tm, _ := newTestModel(t, path)
	boot(t, tm)
	tm.Type("5")
	teatest.WaitFor(t, tm.Output(), func(b []byte) bool {
		return bytes.Contains(b, []byte("alpha-backup")) && bytes.Contains(b, []byte("beta-run"))
	}, teatest.WithDuration(3*time.Second))
	tm.Type("/")
	tm.Type("beta")
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter})
	tm.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
	fm := tm.FinalModel(t, teatest.WithFinalTimeout(2*time.Second))
	m := fm.(*model)
	if m.sessions.filter != "beta" {
		t.Fatalf("filter = %q, want %q", m.sessions.filter, "beta")
	}
	visible := m.sessions.visible(m.store.Data().Sessions)
	if len(visible) != 1 || visible[0].Name != "beta-run" {
		t.Fatalf("visible = %v, want only beta-run", visible)
	}
}

// TestProfilesPageSwitchAddEditDelete: the sidebar Profiles page lists all
// profiles with the active one marked; Enter switches, e opens the shared
// field editor, d confirms before deleting, and the last profile is kept.
func TestProfilesPageSwitchAddEditDelete(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{
			{ID: "p1", Name: "web", Host: "web.example"},
			{ID: "p2", Name: "db", Host: "db.example"},
		}
		d.Settings.DefaultProfile = "web"
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})

	// Sidebar entry (index 7) lands on the page, cursor on the active one.
	nm, _ := m.activateNav(7)
	m = nm.(*model)
	if m.page != pageProfiles {
		t.Fatalf("page = %v, want pageProfiles", m.page)
	}
	if m.profiles.cursor != 0 {
		t.Fatalf("cursor = %d, want 0 (active web first)", m.profiles.cursor)
	}
	if !strings.Contains(m.View(), "(active)") {
		t.Fatal("list should mark the active profile")
	}

	// Down + Enter switches the active profile.
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got := m.store.Data().Settings.DefaultProfile; got != "db" {
		t.Fatalf("DefaultProfile = %q, want db", got)
	}

	// e opens the shared profile-field editor in Settings.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	if m.page != pageSettings || m.settings.step != settingsProfile {
		t.Fatalf("e: page=%v step=%d, want settings/profile-fields", m.page, m.settings.step)
	}

	// Back to Profiles: d/Enter(Cancel) keeps, d/Down/Enter deletes db.
	nm, _ = m.activateNav(7)
	m = nm.(*model)
	if m.profiles.cursor != 1 {
		t.Fatalf("cursor = %d, want 1 (active db)", m.profiles.cursor)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	if !m.profiles.deleteModal {
		t.Fatal("d should open the delete confirm")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.profiles.deleteModal || len(m.store.Data().Profiles) != 2 {
		t.Fatal("Cancel should keep both profiles")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(m.store.Data().Profiles) != 1 || m.store.Data().Profiles[0].Name != "web" {
		t.Fatalf("profiles = %+v, want only web", m.store.Data().Profiles)
	}
	if got := m.store.Data().Settings.DefaultProfile; got != "web" {
		t.Fatalf("DefaultProfile = %q, want fallback to web", got)
	}

	// The last profile can't be deleted…
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	if m.profiles.deleteModal || m.pageErr == "" {
		t.Fatalf("last profile: modal=%v err=%q, want refused", m.profiles.deleteModal, m.pageErr)
	}

	// …but a (the enrollment wizard) still starts from the page.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	if !m.profiles.wizard {
		t.Fatal("a should start the enrollment wizard")
	}
}

// TestSessionsDeleteConfirms: d opens a Cancel-first confirm (the old bare
// y no longer deletes); only Delete removes the selected session, Esc cancels.
func TestSessionsDeleteConfirms(t *testing.T) {
	now := time.Now().UTC()
	path := newTestVault(t, func(d *vault.Data) {
		d.Sessions = []vault.SessionRec{
			{ID: "1", Name: "alpha-backup", Kind: "run",
				CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour)},
			{ID: "2", Name: "beta-run", Kind: "shell",
				CreatedAt: now, UpdatedAt: now},
		}
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.page = pageSessions
	m.contentFocused = true

	// y is inert now.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if m.sessions.deleteModal || len(m.store.Data().Sessions) != 2 {
		t.Fatalf("y: modal=%v sessions=%d, want no modal and 2 sessions", m.sessions.deleteModal, len(m.store.Data().Sessions))
	}

	// d opens the confirm; Enter on Cancel keeps everything.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	if !m.sessions.deleteModal {
		t.Fatal("d should open the delete confirm")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.sessions.deleteModal || len(m.store.Data().Sessions) != 2 {
		t.Fatal("Cancel should close without deleting")
	}

	// d, move to Delete, Enter → newest (beta-run) removed.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got := len(m.store.Data().Sessions); got != 1 {
		t.Fatalf("sessions = %d, want 1 after delete", got)
	}
	if got := m.store.Data().Sessions[0].Name; got != "alpha-backup" {
		t.Fatalf("remaining = %q, want alpha-backup", got)
	}

	// Esc cancels the confirm without deleting.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.sessions.deleteModal || m.page != pageSessions || len(m.store.Data().Sessions) != 1 {
		t.Fatalf("esc: modal=%v page=%v sessions=%d, want closed/still here/1", m.sessions.deleteModal, m.page, len(m.store.Data().Sessions))
	}
}

func TestSyncServeCodeFormat(t *testing.T) {
	path := newTestVault(t, nil)
	tm, _ := newTestModel(t, path)
	boot(t, tm)
	tm.Type("6")
	waitFor(t, tm, "Serve")
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter}) // select Serve (default)
	tm.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	// The code is a bare 32-hex token; the sidebar layout puts other text
	// on the line's left, so no ^ anchor.
	re := regexp.MustCompile(`[0-9a-f]{32}`)
	teatest.WaitFor(t, tm.Output(), func(b []byte) bool {
		return re.Match(b)
	}, teatest.WithDuration(3*time.Second))
}

// TestSyncServeStartsOnEnter: Enter on Serve asks for confirmation, then y
// transitions to the serving step with a 32-hex code and a live listener.
func TestSyncServeStartsOnEnter(t *testing.T) {
	path := newTestVault(t, nil)
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.beginSync()
	m.page = pageSync
	m.contentFocused = true
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.sync.step != syncServeConfirm || m.sync.listener != nil {
		t.Fatalf("step=%d listener=%v, want confirmation before listening", m.sync.step, m.sync.listener)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if m.sync.step != syncServing {
		t.Fatalf("step=%d, want syncServing", m.sync.step)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(m.sync.serveCode) {
		t.Fatalf("serveCode = %q, want 32 hex", m.sync.serveCode)
	}
	if m.sync.listener == nil {
		t.Fatal("listener should be set")
	}
	m.sync.stopServe()
}

// TestTranscriptOSC52Filter is the sessionview filter unit test (plan T20):
// BEL-terminated and ST-terminated OSC 52 sequences are stripped; benign CSI
// (SGR color) passes through untouched.
func TestTranscriptOSC52Filter(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"bel", "before\x1b]52;c;SGVsbG8=\x07after", "beforeafter"},
		{"st", "before\x1b]52;c;SGVsbG8=\x1b\\after", "beforeafter"},
		{"sgr untouched", "\x1b[31mred\x1b[0m", "\x1b[31mred\x1b[0m"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := newTranscriptRecorder()
			if _, err := rec.Write([]byte(c.in)); err != nil {
				t.Fatalf("write: %v", err)
			}
			if got := string(rec.Bytes()); got != c.want {
				t.Fatalf("transcript = %q, want %q", got, c.want)
			}
		})
	}
}

// TestTranscriptStdinNeverRecorded is the direction test (plan T20, spec
// §4.14): keystrokes typed into the REPL input (the local→remote
// direction) must never appear in the entry transcript recorders, which
// only ever receive bytes copied conn→local stdout — and the vault record
// must not contain them either.
func TestTranscriptStdinNeverRecorded(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{ID: "p", Name: "p", Host: "h.example.com"}}
		d.Settings.DefaultProfile = "p"
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.sessEpoch++
	m.view = sessionViewState{
		mode: svRun, dialPhase: dialNone, connState: connConnected,
		epoch: m.sessEpoch, input: newInput("", false),
	}
	m.page = pageSessionView
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	for _, r := range "supersecret" {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // submit → entry with recorder
	if len(m.view.entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(m.view.entries))
	}
	m.Update(runOutputMsg{epoch: m.view.epoch, idx: 0, data: []byte("prompt: ")})
	if bytes.Contains(m.view.entries[0].rec.Bytes(), []byte("supersecret")) {
		t.Fatal("stdin bytes reached the entry recorder")
	}
	if !bytes.Contains(m.view.entries[0].rec.Bytes(), []byte("prompt: ")) {
		t.Fatal("stdout bytes missing from the entry recorder")
	}
	// The REPL renders command blocks: top Esc hint, $ cmd, output below.
	v := m.view.view(m)
	for _, want := range []string{"Esc", "$ supersecret", "prompt: "} {
		if !strings.Contains(v, want) {
			t.Fatalf("view missing %q:\n%s", want, v)
		}
	}
	// Non-zero exit renders [exit N]; zero renders nothing extra.
	m.Update(entryDoneMsg{epoch: m.view.epoch, idx: 0, code: 2})
	if !strings.Contains(m.view.view(m), "[exit 2]") {
		t.Fatal("failed command should show [exit 2]")
	}
	// The vault record is stdout-only too.
	m.recordSession()
	sessions := m.store.Data().Sessions
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
	if bytes.Contains(sessions[0].Transcript, []byte("supersecret")) {
		t.Fatalf("recorded transcript = %q, want stdout only", sessions[0].Transcript)
	}
}

// writeTestEnroll writes a minimal enroll file and returns its path.
func writeTestEnroll(t *testing.T, host, ip string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "client.enroll")
	if err := pki.WriteEnrollFile(p, pki.EnrollFile{Version: 1, Host: host, IP: ip, Port: 443}, testEnrollPass); err != nil {
		t.Fatal(err)
	}
	return p
}

// enterWizard drives one wizard step: put val in the input, press enter.
func enterWizard(m *model, val string) *model {
	m.profiles.input.SetValue(val)
	nm, _ := m.updateProfiles(tea.KeyMsg{Type: tea.KeyEnter})
	return nm.(*model)
}

// TestWizardAsksDialAddressWhenBothEnrolled: both addresses in the enroll
// file → dial step (total 5); invalid answers loop; "ip" lands on the
// fingerprint step with the pin recorded.
func TestWizardAsksDialAddressWhenBothEnrolled(t *testing.T) {
	m := &model{}
	m.profiles = profilesState{wizard: true, step: stepPath, pos: 1, total: 4, input: newInput("path", false)}
	m = enterWizard(m, writeTestEnroll(t, "edge.example.com", "203.0.113.7"))
	if m.profiles.step != stepPass || m.profiles.total != 4 {
		t.Fatalf("after path: step=%d total=%d, want stepPass/4", m.profiles.step, m.profiles.total)
	}
	m = enterWizard(m, testEnrollPass)
	if m.profiles.step != stepDial || m.profiles.total != 5 {
		t.Fatalf("after pass: step=%d total=%d, want stepDial/5", m.profiles.step, m.profiles.total)
	}
	m = enterWizard(m, "x")
	if m.profiles.step != stepDial || m.profiles.err == "" {
		t.Fatalf("invalid dial answer: step=%d err=%q, want stay on stepDial with an error", m.profiles.step, m.profiles.err)
	}
	m = enterWizard(m, "ip")
	if m.profiles.step != stepFingerprint || m.profiles.connect != "ip" || m.profiles.pos != 4 {
		t.Fatalf("after dial: step=%d connect=%q pos=%d, want stepFingerprint/ip/4", m.profiles.step, m.profiles.connect, m.profiles.pos)
	}
}

// TestWizardSkipsDialForSingleAddress: one address → no dial step, the
// 4-step wizard is unchanged.
func TestWizardSkipsDialForSingleAddress(t *testing.T) {
	m := &model{}
	m.profiles = profilesState{wizard: true, step: stepPath, pos: 1, total: 4, input: newInput("path", false)}
	m = enterWizard(m, writeTestEnroll(t, "edge.example.com", ""))
	if m.profiles.step != stepPass || m.profiles.total != 4 {
		t.Fatalf("after path: step=%d total=%d, want stepPass/4", m.profiles.step, m.profiles.total)
	}
	m = enterWizard(m, testEnrollPass)
	if m.profiles.step != stepFingerprint || m.profiles.total != 4 {
		t.Fatalf("after pass: step=%d total=%d, want stepFingerprint/4", m.profiles.step, m.profiles.total)
	}
}

// TestWizardRejectsWrongPassphrase: a passphrase that does not decrypt the
// enroll file keeps the wizard on the passphrase step with a local error.
func TestWizardRejectsWrongPassphrase(t *testing.T) {
	m := &model{}
	m.profiles = profilesState{wizard: true, step: stepPath, pos: 1, total: 4, input: newInput("path", false)}
	m = enterWizard(m, writeTestEnroll(t, "edge.example.com", ""))
	m = enterWizard(m, "not the right passphrase")
	if m.profiles.step != stepPass || !strings.Contains(m.profiles.err, "cannot decrypt") {
		t.Fatalf("after wrong pass: step=%d err=%q, want stepPass with a decrypt error", m.profiles.step, m.profiles.err)
	}
}

// TestWizardEnrollRunsAsCommand: the device-name step must hand the tea loop a
// COMMAND that enrolls and posts the outcome to the funnel. The old shape
// pushed a func() tea.Msg VALUE into the funnel instead — no handler executes
// that, so the wizard closed and the enrollment silently never ran.
func TestWizardEnrollRunsAsCommand(t *testing.T) {
	p := filepath.Join(t.TempDir(), "client.enroll")
	// Port 1 on loopback: refused immediately, so EnrollProfile fails fast
	// without a server.
	if err := pki.WriteEnrollFile(p, pki.EnrollFile{Version: 1, Host: "127.0.0.1", Port: 1}, testEnrollPass); err != nil {
		t.Fatal(err)
	}
	m := &model{waiting: make(chan tea.Msg, 16)}
	m.profiles = profilesState{wizard: true, step: stepPath, pos: 1, total: 4, input: newInput("path", false)}
	m = enterWizard(m, p)
	m = enterWizard(m, testEnrollPass) // → fingerprint
	m = enterWizard(m, "y")            // → device name
	if m.profiles.step != stepDevice {
		t.Fatalf("step = %d, want stepDevice", m.profiles.step)
	}

	m.profiles.input.SetValue("laptop")
	_, cmd := m.updateProfiles(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("device step returned no command — enrollment would never run")
	}
	msg := cmd()
	batch, ok := msg.(tea.BatchMsg)
	if !ok || len(batch) == 0 {
		t.Fatalf("device step cmd produced %T, want a batch carrying the enroll command", msg)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		batch[0]()
	}()
	select {
	case got := <-m.waiting:
		if _, isFunc := got.(func() tea.Msg); isFunc {
			t.Fatal("funnel received a bare closure — nothing executes it")
		}
		if _, ok := got.(errMsg); !ok {
			t.Fatalf("funnel message = %T, want errMsg for the unreachable target", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("enrollment never posted a result to the funnel")
	}
	<-done
}

// TestGoHomeKeepsSidebarCursor: esc from a page returns to Home but leaves
// the sidebar cursor on the item you entered from (not reset to Home).
func TestGoHomeKeepsSidebarCursor(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageSettings
	m.sidebarCursor = 6 // Settings
	m.contentFocused = true
	m.goHome()
	if m.page != pageHome {
		t.Fatalf("page = %v, want home", m.page)
	}
	if m.contentFocused {
		t.Fatal("contentFocused should be false after goHome")
	}
	if m.sidebarCursor != 6 {
		t.Fatalf("sidebarCursor = %d, want 6 (kept on Settings)", m.sidebarCursor)
	}
}

// TestSelectStateMove: up/down clamp at the ends; chosen returns the option.
func TestSelectStateMove(t *testing.T) {
	s := newSelect("op", "a", "b", "c")
	up := tea.KeyMsg{Type: tea.KeyUp}
	down := tea.KeyMsg{Type: tea.KeyDown}
	if !s.move(up) {
		t.Fatal("up should be consumed")
	}
	if s.cursor != 0 {
		t.Fatalf("cursor at top after up = %d, want 0", s.cursor)
	}
	s.move(down)
	s.move(down)
	if s.cursor != 2 || s.chosen() != "c" {
		t.Fatalf("cursor = %d chosen = %q, want 2/c", s.cursor, s.chosen())
	}
	s.move(down)
	if s.cursor != 2 {
		t.Fatalf("cursor after down at bottom = %d, want 2", s.cursor)
	}
}

// TestQuitConfirmTransition: activating Quit sets the confirm dialog; y
// would quit, n cancels.
func TestQuitConfirmTransition(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageHome
	m.sidebarCursor = 8 // Quit (no Home entry — digits stay 1–9)
	m.contentFocused = false
	nm, _ := m.activateNav(8)
	m = nm.(*model)
	if !m.quitConfirm {
		t.Fatal("activateNav(Quit) should set quitConfirm")
	}
	// n cancels
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	m = nm.(*model)
	if m.quitConfirm {
		t.Fatal("n should clear quitConfirm")
	}
}

// TestQuitConfirmModal: the Quit-menu confirmation is a centered select
// modal — Enter on Cancel (default) cancels, y or Enter on Quit quits,
// Esc cancels.
func TestQuitConfirmModal(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageHome
	m.sidebarCursor = 8 // Quit
	nm, cmd := m.activateNav(8)
	m = nm.(*model)
	if !m.quitConfirm {
		t.Fatal("activateNav(Quit) should open the quit modal")
	}
	if cmd != nil {
		t.Fatal("opening the modal must not quit")
	}
	// Enter on the default Cancel cancels.
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(*model)
	if m.quitConfirm {
		t.Fatal("Enter on Cancel should close the modal")
	}
	// Reopen: down moves to Quit, Enter quits.
	m.openQuitConfirm()
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("Enter on Quit should return a quit command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("Enter on Quit must produce tea.QuitMsg")
	}
	// y quits directly, Esc cancels.
	m.openQuitConfirm()
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if cmd == nil {
		t.Fatal("y should return a quit command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("y must produce tea.QuitMsg")
	}
	m.openQuitConfirm()
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = nm.(*model)
	if m.quitConfirm {
		t.Fatal("Esc should cancel the quit modal")
	}
}

// TestVerifierUsesProfilePassphrase: the TUI derives the auth verifier from
// the profile's CONNECTION passphrase + salt (same inputs as the CLI) —
// never the vault unlock password. Getting this wrong made every
// shell/run/files authentication fail server-side.
func TestVerifierUsesProfilePassphrase(t *testing.T) {
	p := vault.Profile{Passphrase: []byte("conn-passphrase"), Salt: []byte("salt")}
	got := verifierFor(p)
	if !bytes.Equal(got, auth.KDF("conn-passphrase", []byte("salt"))) {
		t.Fatal("verifier must be KDF(connection passphrase, profile salt)")
	}
	if bytes.Equal(got, auth.KDF("vault-password", []byte("salt"))) {
		t.Fatal("verifier must not depend on the vault password")
	}
}

// TestNeedsAddrChoice: both addresses and different → true; single → false.
func TestNeedsAddrChoice(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{ID: "p", Name: "p", Host: "h.example.com", IP: "203.0.113.7"}}
		d.Settings.DefaultProfile = "p"
	})
	m := newModel(path)
	// store nil until boot — exercise the helper on a built model.
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	if !m.needsAddrChoice() {
		t.Fatal("host+ip different should need addr choice")
	}
	m.store.Data().Profiles[0].IP = ""
	if m.needsAddrChoice() {
		t.Fatal("ip empty should skip addr choice")
	}
}

// TestRunCmdAcceptsSpace: space arrives as a distinct KeyType (not
// KeyRunes) and must land in the REPL textinput.
func TestRunCmdAcceptsSpace(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageSessionView
	m.view = sessionViewState{mode: svRun, dialPhase: dialNone, input: newInput("", false)}
	for _, r := range "echo hi" {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	m.Update(tea.KeyMsg{Type: tea.KeySpace})
	for _, r := range "there" {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	if got := m.view.input.Value(); got != "echo hi there" {
		t.Fatalf("input = %q, want %q", got, "echo hi there")
	}
}

// TestDialAutoSkipsProtocol: the address dialog's "auto" option randomly
// picks ip or domain and jumps straight to connecting — the protocol
// dialog never appears and the pin stays "" (full failover).
func TestDialAutoSkipsProtocol(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{ID: "p", Name: "p", Host: "h.example.com", IP: "203.0.113.7"}}
		d.Settings.DefaultProfile = "p"
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.beginSessionView(svShell)
	if m.view.dialPhase != dialAddr {
		t.Fatalf("dialPhase = %d, want dialAddr (both addresses)", m.view.dialPhase)
	}
	// Cursor starts on "auto" — Enter accepts it. Shell now probes with a
	// connection log (one line per action) before the handover, so dial
	// completion lands in connConnecting with a seeded log; the probe cmd
	// itself is not executed by this unit-level Update.
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.dialPhase != dialNone {
		t.Fatalf("dialPhase = %d, want dialNone (auto skips protocol)", m.view.dialPhase)
	}
	if m.view.connect != "ip" && m.view.connect != "domain" {
		t.Fatalf("connect = %q, want ip or domain", m.view.connect)
	}
	if m.view.pin != "" {
		t.Fatalf("pin = %q, want empty (auto failover)", m.view.pin)
	}
	if m.view.connState != connConnecting {
		t.Fatalf("connState = %d, want connConnecting (probe before handover)", m.view.connState)
	}
	if len(m.view.connLogs) == 0 {
		t.Fatal("probe should seed the connection log")
	}
}

// TestRunPromptsCommandBeforeDial: New Run opens straight into the REPL —
// no dial dialogs first. Enter stages the command and only then raises the
// dial choice (launchCommand → pendingCmd → primeDial).
func TestRunPromptsCommandBeforeDial(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{ID: "p", Name: "p", Host: "h.example.com", IP: "203.0.113.7"}}
		d.Settings.DefaultProfile = "p"
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.beginSessionView(svRun)
	if m.view.dialPhase != dialNone {
		t.Fatalf("dialPhase = %d, want dialNone before the command", m.view.dialPhase)
	}
	if m.view.connState != connIdle {
		t.Fatalf("connState = %d, want connIdle", m.view.connState)
	}
	typeKeys(m, "uptime")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.dialPhase != dialAddr {
		t.Fatalf("after Enter: dialPhase = %d, want dialAddr (command staged)", m.view.dialPhase)
	}
	if m.view.pendingCmd != "uptime" {
		t.Fatalf("pendingCmd = %q, want uptime", m.view.pendingCmd)
	}
	if m.view.input.Value() != "" {
		t.Fatalf("input = %q, want cleared after staging", m.view.input.Value())
	}
}

// TestRedrawCmd: the forced redraw clears the screen and re-reports a
// usable terminal size (falling back to the stored size off-tty).
func TestRedrawCmd(t *testing.T) {
	m := newModel("unused.vps")
	m.width, m.height = 100, 30
	bm, ok := m.redrawCmd()().(tea.BatchMsg)
	if !ok {
		t.Fatal("redrawCmd should be a batch")
	}
	var sawClear, sawSize bool
	for _, c := range bm {
		msg := c()
		if msg == nil {
			continue
		}
		if ws, ok := msg.(tea.WindowSizeMsg); ok {
			if ws.Width <= 0 || ws.Height <= 0 {
				t.Fatalf("size msg = %dx%d, want positive", ws.Width, ws.Height)
			}
			sawSize = true
			continue
		}
		if strings.Contains(fmt.Sprintf("%T", msg), "clearScreen") {
			sawClear = true
		}
	}
	if !sawClear {
		t.Fatal("redrawCmd must clear the screen")
	}
	if !sawSize {
		t.Fatal("redrawCmd must re-report the terminal size")
	}
	if cmd := m.beginSessionView(svRun); cmd == nil {
		t.Fatal("beginSessionView should request a clean redraw")
	}
}

// TestSessionCloseAsksToSave: Esc with recorded content opens the save
// prompt — Save records the session, Don't save leaves none, Esc dismisses
// the prompt; an empty session leaves silently.
func TestSessionCloseAsksToSave(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{ID: "p", Name: "p", Host: "h.example.com"}}
		d.Settings.DefaultProfile = "p"
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})

	// Recorded content → the prompt appears.
	m.beginSessionView(svRun)
	m.appendEntry("uptime")
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.view.saveModal {
		t.Fatal("esc with entries should open the save prompt")
	}
	// Esc dismisses the prompt and stays in the session.
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.view.saveModal || m.page != pageSessionView {
		t.Fatalf("esc on prompt: modal=%v page=%v, want dismissed and still in session", m.view.saveModal, m.page)
	}
	// Reopen and save with s.
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.view.saveModal {
		t.Fatal("prompt should reopen")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	if m.page != pageHome {
		t.Fatalf("page = %v, want home after save", m.page)
	}
	if got := len(st.Data().Sessions); got != 1 {
		t.Fatalf("sessions = %d, want 1 recorded", got)
	}

	// Don't save with n records nothing.
	m.beginSessionView(svRun)
	m.appendEntry("id")
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.view.saveModal {
		t.Fatal("second session should prompt")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if m.page != pageHome {
		t.Fatalf("page = %v, want home", m.page)
	}
	if got := len(st.Data().Sessions); got != 1 {
		t.Fatalf("sessions = %d, want still 1 (don't save)", got)
	}

	// Nothing recorded → no prompt at all.
	m.beginSessionView(svRun)
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.view.saveModal || m.page != pageHome {
		t.Fatalf("empty session: modal=%v page=%v, want silent exit", m.view.saveModal, m.page)
	}
}

// TestShellProbesThenHandsOver: a successful probe in shell mode starts the
// terminal handover — with no program attached it refuses cleanly.
func TestShellProbesThenHandsOver(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageSessionView
	m.view = sessionViewState{mode: svShell, dialPhase: dialNone, epoch: 3,
		connState: connConnecting, connLogs: []string{"dialing x…"}, input: newInput("", false)}
	m.Update(connectDoneMsg{epoch: 3, err: nil})
	if m.pageErr == "" {
		t.Fatal("handover without a program should set pageErr")
	}
	// A failed probe stays in the session with the log intact (retry).
	m = newModel("unused.vps")
	m.page = pageSessionView
	m.view = sessionViewState{mode: svShell, dialPhase: dialNone, epoch: 1,
		connState: connConnecting, connLogs: []string{"dialing x…"}, input: newInput("", false)}
	m.Update(connectDoneMsg{epoch: 1, err: errors.New("connection refused")})
	if m.view.connState != connFailed {
		t.Fatalf("connState = %d, want connFailed", m.view.connState)
	}
	if len(m.view.connLogs) == 0 {
		t.Fatal("failed probe should keep the connection log for display")
	}
}

// TestDisconnectModalOpensAndDismisses: ctrl+c inside a session opens the
// disconnect confirm, a second ctrl+c dismisses it, Esc closes it too —
// the app never quits from here.
func TestDisconnectModalOpensAndDismisses(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageSessionView
	m.view = sessionViewState{mode: svShell, dialPhase: dialNone, input: newInput("", false)}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if !m.view.disconnectModal {
		t.Fatal("first ctrl+c should open the disconnect modal")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if m.view.disconnectModal {
		t.Fatal("second ctrl+c should dismiss the modal")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if !m.view.disconnectModal {
		t.Fatal("modal should reopen")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.view.disconnectModal {
		t.Fatal("esc should close the modal")
	}
	if m.page != pageSessionView {
		t.Fatalf("page = %v, want to stay on the session view", m.page)
	}
}

// TestCtrlBTogglesSidebar: ctrl+b hides the menu and gives the content the
// reclaimed width; the live shell keeps the key (readline backward-char).
func TestCtrlBTogglesSidebar(t *testing.T) {
	m := newModel("unused.vps")
	m.width, m.height = 100, 30
	m.page = pageHome

	if !m.sidebarVisible || !strings.Contains(m.layout("CONTENT"), "Sessions") {
		t.Fatal("sidebar should start visible")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlB})
	if m.sidebarVisible {
		t.Fatal("ctrl+b should hide the sidebar")
	}
	if strings.Contains(m.layout("CONTENT"), "Sessions") {
		t.Fatal("hidden layout still renders the menu")
	}
	// The invisible cursor must not swallow nav keys (Enter would fire the
	// selected item, e.g. New Shell with no profile).
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.pageErr != "" || m.page != pageHome {
		t.Fatalf("hidden sidebar consumed Enter: page=%d err=%q", m.page, m.pageErr)
	}
	if got, _ := m.paneSize(); got != m.width-4 {
		t.Fatalf("pane width = %d, want %d with the sidebar hidden", got, m.width-4)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlB})
	if !m.sidebarVisible || !strings.Contains(m.layout("CONTENT"), "Sessions") {
		t.Fatal("second ctrl+b should restore the sidebar")
	}

	// Live shell: the key belongs to the PTY, not the layout.
	m.page = pageSessionView
	m.view = sessionViewState{mode: svShell, dialPhase: dialNone, input: newInput("", false)}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlB})
	if !m.sidebarVisible {
		t.Fatal("ctrl+b inside a session must not toggle the sidebar")
	}
}

// TestDoubleEscExitsPage: first esc steps back one, second quick esc exits.
func TestDoubleEscExitsPage(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageVault
	m.vaultPage = vaultState{step: vaultPath, op: "Export"}
	// First esc: back to vaultOp.
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.vaultPage.step != vaultOp || m.page == pageHome {
		t.Fatalf("first esc: step=%d page=%d, want step=vaultOp still on page", m.vaultPage.step, m.page)
	}
	// Second esc within 400ms: exit to home.
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.page != pageHome {
		t.Fatalf("second quick esc: page=%d, want pageHome", m.page)
	}
}

// TestEscStepsBackInWizard: single esc (with gap) steps one at a time.
func TestEscStepsBackInWizard(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageVault
	m.vaultPage = vaultState{step: vaultConfirm, op: "Export", path: "p", pass: "s"}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.vaultPage.step != vaultPass {
		t.Fatalf("esc: step=%d, want vaultPass", m.vaultPage.step)
	}
	// Simulate time gap so the next esc is a step-back, not a double-esc exit.
	m.lastEsc = time.Now().Add(-time.Second)
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.vaultPage.step != vaultPath {
		t.Fatalf("esc after gap: step=%d, want vaultPath", m.vaultPage.step)
	}
}

// TestSessionsEscClosesFilter: esc while filtering clears the filter input
// and returns to the list — does not exit the page.
func TestSessionsEscClosesFilter(t *testing.T) {
	path := newTestVault(t, nil)
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.page = pageSessions
	m.sessions.filtering = true
	m.sessions.input = newInput("filter", false)
	m.sessions.input.SetValue("beta")
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.sessions.filtering {
		t.Fatal("esc should close the filter input")
	}
	if m.page != pageSessions {
		t.Fatalf("esc closing filter should stay on pageSessions, got %d", m.page)
	}
}

// TestSessionContinueEscBackToList: Enter on a session opens the continued
// REPL (transcript + input); esc steps back to the sessions list, not Home.
func TestSessionContinueEscBackToList(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Sessions = append(d.Sessions, vault.SessionRec{
			ID: "s1", Kind: "run", Name: "echo hi",
			CreatedAt: nowUTC(), UpdatedAt: nowUTC(), Transcript: []byte("hi\n"),
		})
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.page = pageSessions
	m.contentFocused = true
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.page != pageSessionView {
		t.Fatalf("enter: page=%d, want pageSessionView", m.page)
	}
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	if !strings.Contains(m.View(), "hi") {
		t.Fatal("continued session should render the prior transcript")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.page != pageSessions {
		t.Fatalf("esc from continue: page=%d, want pageSessions", m.page)
	}
}

// TestContinueDialsOnFirstCommand: a continued shell session opens with
// no dialog; the first Enter raises the protocol dialog (shell has no
// REPL — every Enter opens a shell handover once a target is chosen).
func TestContinueDialsOnFirstCommand(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = append(d.Profiles,
			vault.Profile{ID: "p0", Name: "p0", Host: "other.example", Port: 1},
			vault.Profile{ID: "p1", Name: "p1", Host: "h.example", Port: 19996},
		)
		d.Settings.DefaultProfile = "p0"
		d.Sessions = append(d.Sessions, vault.SessionRec{
			ID: "s1", ProfileID: "p1", Kind: "shell", Name: "uptime",
			CreatedAt: nowUTC(), UpdatedAt: nowUTC(), Transcript: []byte("up 3 days\n"),
		})
	})
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.page = pageSessions
	m.contentFocused = true
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.page != pageSessionView {
		t.Fatalf("enter: page=%d, want pageSessionView", m.page)
	}
	if m.view.mode != svShell {
		t.Fatalf("mode=%d, want svShell (kind=shell)", m.view.mode)
	}
	if m.view.dialPhase != dialNone {
		t.Fatal("continue should open with no dialog")
	}
	if got := st.Data().Settings.DefaultProfile; got != "p1" {
		t.Fatalf("DefaultProfile=%q, want session's profile p1", got)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.dialPhase != dialProto {
		t.Fatalf("first Enter: dialPhase=%d, want dialProto", m.view.dialPhase)
	}
}

// Shell mode has no REPL: typed runes never reach a textinput, and the
// handover result files the transcript into its entry and resets state
// (prog == nil in tests — Restore is skipped, never panics).
func TestShellHandoverState(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageSessionView
	m.view = sessionViewState{mode: svShell, dialPhase: dialNone, epoch: 7, input: newInput("", false)}
	for _, r := range "whoami" {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	if got := m.view.input.Value(); got != "" {
		t.Fatalf("shell input = %q, want empty (no REPL)", got)
	}
	idx := m.appendEntry("(shell)")
	m.Update(handoverDoneMsg{epoch: 7, idx: idx, code: 3, transcript: []byte("up 3 days\n")})
	e := m.view.entries[idx]
	if !e.done || e.code != 3 {
		t.Fatalf("entry = done:%v code:%d, want done/3", e.done, e.code)
	}
	if got := string(e.rec.Bytes()); got != "up 3 days\n" {
		t.Fatalf("transcript = %q", got)
	}
	if m.view.busy {
		t.Fatal("busy should clear after handover")
	}
	if m.view.connState != connDisconnected {
		t.Fatalf("connState = %d, want connDisconnected", m.view.connState)
	}
}

// TestVaultChangePasswordWizard: the vault page's Change password op asks
// for the new passphrase twice, re-keys the open store, and notices.
func TestVaultChangePasswordWizard(t *testing.T) {
	path := newTestVault(t, nil)
	m := newModel(path)
	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	m.store = st
	m.page = pageVault
	m.contentFocused = true
	m.beginVault()
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.vaultPage.op != "Change password" || m.vaultPage.step != vaultPass {
		t.Fatalf("op=%q step=%d, want Change password / vaultPass", m.vaultPage.op, m.vaultPage.step)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("np")})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.vaultPage.step != vaultConfirm {
		t.Fatalf("step=%d, want vaultConfirm", m.vaultPage.step)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("np")})
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("expected re-key command")
	}
	done, ok := cmd().(vaultIODoneMsg)
	if !ok || done.err != nil {
		t.Fatalf("ChangePassword: %+v", cmd())
	}
	m.Update(done)
	if m.notice != "vault password changed" {
		t.Fatalf("notice = %q", m.notice)
	}
	st.Close()
	s2, err := vault.Open(path, "np")
	if err != nil {
		t.Fatalf("open with new password: %v", err)
	}
	s2.Close()
	if _, err := vault.Open(path, testPass); err == nil {
		t.Fatal("old password should no longer open the vault")
	}
}

// TestSyncBackStopsServing: esc from the serving step stops the listener
// and returns to the operation select.
func TestSyncBackStopsServing(t *testing.T) {
	m := newModel("unused.vps")
	m.page = pageSync
	m.sync.step = syncServing
	m.sync.serveCode = "deadbeef"
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.sync.step != syncOp {
		t.Fatalf("esc from serving: step=%d, want syncOp", m.sync.step)
	}
	if m.sync.listener != nil {
		t.Fatal("listener should be closed")
	}
}

// TestSettingsProfileEditSaves: editing a dial-side field in the profile
// page persists it (host stays read-only).
func TestSettingsProfileEditSaves(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{
			ID: "vps", Name: "vps", Host: "example.com", IP: "1.2.3.4", Port: 19996,
		}}
		d.Settings.DefaultProfile = "vps"
	})
	tm, _ := newTestModel(t, path)
	boot(t, tm)
	tm.Type("7")                            // Settings
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter}) // Profile
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter}) // IP (first field)
	for i := 0; i < len("1.2.3.4"); i++ {
		tm.Send(tea.KeyMsg{Type: tea.KeyBackspace})
	}
	tm.Type("10.1.2.3")
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter}) // save
	waitFor(t, tm, "profile saved")
	tm.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
	tm.WaitFinished(t, teatest.WithFinalTimeout(2*time.Second))

	s, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := s.Data().Profiles[0]
	if p.IP != "10.1.2.3" {
		t.Fatalf("IP = %q, want 10.1.2.3", p.IP)
	}
	if p.Host != "example.com" {
		t.Fatalf("Host changed to %q — must stay read-only", p.Host)
	}
}

// The profile settings' Dial host field writes the stored override (the
// client then dials it on 443 with the enrolled domain as SNI) and rejects
// malformed values before saving. It also proves the Reverse proxy toggle is
// still reachable at its current index — an index drift here silently made
// the toggle a no-op.
func TestSettingsProfileDialHostAndToggle(t *testing.T) {
	path := newTestVault(t, func(d *vault.Data) {
		d.Profiles = []vault.Profile{{ID: "vps", Name: "vps", Host: "example.com", IP: "203.0.113.7", Port: 8443}}
		d.Settings.DefaultProfile = "vps"
	})
	tm, m := newTestModel(t, path)
	boot(t, tm)
	tm.Type("7")
	// Settings → Profile.
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter})
	waitFor(t, tm, "Dial host")

	// Save an address.
	if err := m.saveField(4, "198.51.100.9"); err != nil {
		t.Fatalf("save dial host: %v", err)
	}
	if err := m.saveField(4, "bad host/name"); err == nil {
		t.Fatal("malformed dial host was accepted")
	}

	// Toggle is at index 2 in profileFields; it must actually flip.
	p, ok := m.selectedProfile()
	if !ok {
		t.Fatal("no selected profile")
	}
	before := p.ReverseProxy
	m.toggleProfileBool(2)
	after, _ := m.selectedProfile()
	if after.ReverseProxy == before {
		t.Fatal("reverse-proxy toggle did nothing")
	}

	tm.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
	tm.WaitFinished(t, teatest.WithFinalTimeout(2*time.Second))

	st, err := vault.Open(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := st.Data().Profiles[0].DialHostOverride; got != "198.51.100.9" {
		t.Fatalf("stored dial host = %q, want 198.51.100.9", got)
	}
}
