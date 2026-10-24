package tui

import (
	"testing"

	"github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/vault"
)

func commandModel(t *testing.T) *model {
	t.Helper()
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
	t.Cleanup(func() { st.Close() })
	m.store = st
	m.page = pageCommands
	m.contentFocused = true
	return m
}

func typeKeys(m *model, s string) {
	for _, r := range s {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

func TestNavHasCommandsPage(t *testing.T) {
	want := []struct {
		label string
		digit rune
	}{
		{"New Shell", '1'}, {"New Run", '2'}, {"Commands", '3'}, {"Files", '4'},
		{"Sessions", '5'}, {"Sync", '6'}, {"Settings", '7'}, {"Profiles", '8'},
		{"Quit", '9'},
	}
	for i, w := range want {
		if navItems[i].label != w.label || navItems[i].digit != w.digit {
			t.Fatalf("navItems[%d] = %+v, want %s/%c", i, navItems[i], w.label, w.digit)
		}
	}
}

func TestActivateNavOpensCommands(t *testing.T) {
	m := commandModel(t)
	m.page = pageHome
	m.sidebarCursor = 2
	nm, _ := m.activateNav(2)
	m = nm.(*model)
	if m.page != pageCommands || !m.contentFocused {
		t.Fatalf("page=%v focused=%v, want commands/content", m.page, m.contentFocused)
	}
}

func TestCommandsAddEditDelete(t *testing.T) {
	m := commandModel(t)

	// Add a global command with one argument.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	typeKeys(m, "restart")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	typeKeys(m, "systemctl restart {svc}")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.commands.step != cmdScope {
		t.Fatalf("step = %d, want scope", m.commands.step)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // Global
	d := m.store.Data()
	if len(d.Commands) != 1 {
		t.Fatalf("commands = %+v", d.Commands)
	}
	c := d.Commands[0]
	if c.Name != "restart" || c.Cmd != "systemctl restart {svc}" || c.ProfileID != "" || c.Deleted {
		t.Fatalf("saved command = %+v", c)
	}
	if m.commands.step != cmdList {
		t.Fatalf("editor did not close: step=%d", m.commands.step)
	}

	// Duplicate in the same scope is rejected and keeps the editor open.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	typeKeys(m, "restart")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	typeKeys(m, "echo hi")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.commands.step != cmdScope || m.commands.err == "" {
		t.Fatalf("duplicate not rejected: step=%d err=%q", m.commands.step, m.commands.err)
	}
	m.commands.reset()

	// Edit: change the profile scope.
	m.commands.cursor = 0
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // keep name
	m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // keep command
	m.Update(tea.KeyMsg{Type: tea.KeyDown})  // Profile: web
	m.Update(tea.KeyMsg{Type: tea.KeyDown})  // Profile: db
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	d = m.store.Data()
	if d.Commands[0].ProfileID != "p2" {
		t.Fatalf("scope = %q, want p2", d.Commands[0].ProfileID)
	}

	// Delete writes a tombstone and hides the row.
	m.commands.cursor = 0
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m.Update(tea.KeyMsg{Type: tea.KeyDown}) // Delete (not Cancel)
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(visibleCommands(m.store.Data())) != 0 {
		t.Fatal("deleted command still visible")
	}
	if !m.store.Data().Commands[0].Deleted {
		t.Fatal("delete must leave a tombstone")
	}
}

func TestRunPaletteFiltersAndExpands(t *testing.T) {
	m := commandModel(t)
	d := m.store.Data()
	d.Commands = []vault.Command{
		{ID: "g", Name: "global", Cmd: "echo {x}"},
		{ID: "mine", Name: "mine", Cmd: "uptime", ProfileID: "p1"},
		{ID: "other", Name: "other", Cmd: "df -h", ProfileID: "p2"},
	}
	m.sessEpoch++
	m.view = sessionViewState{
		mode: svRun, dialPhase: dialNone, connState: connConnected, connect: "domain",
		epoch: m.sessEpoch, input: newInput("", false),
	}
	m.page = pageSessionView
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlP})
	if m.view.palette == nil {
		t.Fatal("Ctrl+P did not open the palette")
	}
	if len(m.view.palette.items) != 2 {
		t.Fatalf("items = %d, want 2 (global + p1)", len(m.view.palette.items))
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // select "global" (sorted first)
	if m.view.palette.step != rpArgs {
		t.Fatalf("step = %d, want args", m.view.palette.step)
	}
	typeKeys(m, "a b")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.palette != nil {
		t.Fatal("palette should close after the last argument")
	}
	if len(m.view.entries) != 1 || m.view.entries[0].cmd != "echo 'a b'" {
		t.Fatalf("entries = %+v", m.view.entries)
	}
}

func TestRunPaletteStagesDuringDial(t *testing.T) {
	m := commandModel(t)
	m.store.Data().Commands = []vault.Command{{ID: "g", Name: "g", Cmd: "uptime"}}
	m.sessEpoch++
	m.view = sessionViewState{
		mode: svRun, dialPhase: dialProto, connState: connIdle, connect: "domain",
		epoch: m.sessEpoch, input: newInput("", false),
	}
	m.page = pageSessionView
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlP})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.pendingCmd != "uptime" || len(m.view.entries) != 0 {
		t.Fatalf("pending=%q entries=%d, want staged command", m.view.pendingCmd, len(m.view.entries))
	}
}
