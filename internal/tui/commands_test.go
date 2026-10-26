package tui

import (
	"strings"
	"testing"
	"time"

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

// searchCommandsModel is the Commands page with a list whose titles and
// commands differ, so t/ and c/ can be told apart: "web" is only a title,
// "pull" is only a command, "nginx" is both.
func searchCommandsModel(t *testing.T) *model {
	t.Helper()
	m := commandModel(t)
	m.store.Data().Commands = []vault.Command{
		{ID: "a1", Name: "deploy web", Cmd: "git pull && make deploy"},
		{ID: "a2", Name: "restart nginx", Cmd: "systemctl restart nginx"},
		{ID: "a3", Name: "uptime", Cmd: "uptime"},
		{ID: "a4", Name: "disk", Cmd: "df -h", ProfileID: "p1"},
	}
	return m
}

func TestParseCmdQuery(t *testing.T) {
	cases := []struct {
		raw  string
		want cmdQuery
	}{
		{"", cmdQuery{}},
		{"  SSH  ", cmdQuery{text: "ssh"}},
		{"ssh", cmdQuery{text: "ssh"}},
		{"t/ssh", cmdQuery{text: "ssh", field: cmdMatchTitle}},
		{"T/Ssh", cmdQuery{text: "ssh", field: cmdMatchTitle}},
		{"c/git pull", cmdQuery{text: "git pull", field: cmdMatchCommand}},
		{"C/X", cmdQuery{text: "x", field: cmdMatchCommand}},
		{"x/y", cmdQuery{text: "x/y"}},
		{"t/", cmdQuery{field: cmdMatchTitle}},
	}
	for _, c := range cases {
		if got := parseCmdQuery(c.raw); got != c.want {
			t.Errorf("parseCmdQuery(%q) = %+v, want %+v", c.raw, got, c.want)
		}
	}
	if got := parseCmdQuery("t/x").label(); got != "title only" {
		t.Errorf("title label = %q", got)
	}
	if got := parseCmdQuery("c/x").label(); got != "command only" {
		t.Errorf("command label = %q", got)
	}
	if got := parseCmdQuery("x").label(); got != "title + command" {
		t.Errorf("both label = %q", got)
	}
}

// "/" opens the box and every keystroke narrows the list live, with the
// match mode and count rendered above it.
func TestCommandsSearchFiltersLive(t *testing.T) {
	m := searchCommandsModel(t)
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	if !m.commands.searching || m.commands.step != cmdList {
		t.Fatalf("searching=%v step=%d, want an open search box", m.commands.searching, m.commands.step)
	}

	typeKeys(m, "nginx") // both fields: title + command of a2
	if got := len(m.commands.visible(m.store.Data())); got != 1 {
		t.Fatalf("visible = %d, want 1", got)
	}
	view := m.commands.view(m)
	for _, want := range []string{"search: nginx", "title + command", "1 match", "restart nginx"} {
		if !strings.Contains(view, want) {
			t.Fatalf("view missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "uptime") || strings.Contains(view, "deploy web") {
		t.Fatalf("view kept non-matching rows:\n%s", view)
	}

	// t/ searches titles only: "pull" is a command word, not a title word.
	m.commands.input.SetValue("")
	typeKeys(m, "t/pull")
	if got := len(m.commands.visible(m.store.Data())); got != 0 {
		t.Fatalf("t/pull visible = %d, want 0", got)
	}
	view = m.commands.view(m)
	if !strings.Contains(view, "title only") || !strings.Contains(view, "(no commands match)") {
		t.Fatalf("title-only empty view wrong:\n%s", view)
	}

	// c/ searches commands only: "web" is a title, "pull" is a command.
	m.commands.input.SetValue("")
	typeKeys(m, "c/pull")
	if got := len(m.commands.visible(m.store.Data())); got != 1 {
		t.Fatalf("c/pull visible = %d, want 1", got)
	}
	if view = m.commands.view(m); !strings.Contains(view, "command only") || !strings.Contains(view, "deploy web") {
		t.Fatalf("command-only view wrong:\n%s", view)
	}

	// Prefixes are case-insensitive.
	m.commands.input.SetValue("")
	typeKeys(m, "T/WEB")
	if got := len(m.commands.visible(m.store.Data())); got != 1 {
		t.Fatalf("T/WEB visible = %d, want 1", got)
	}
}

// Enter applies the query, closes the box, and resets the cursor to the
// first visible row; arrows then move over the filtered list only.
func TestCommandsSearchEnterApplies(t *testing.T) {
	m := searchCommandsModel(t)
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	typeKeys(m, "t/zzz") // matches no title
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.commands.searching {
		t.Fatal("Enter did not close the search box")
	}
	if m.commands.filter != "t/zzz" {
		t.Fatalf("filter = %q, want t/zzz", m.commands.filter)
	}
	if m.commands.cursor != 0 {
		t.Fatalf("cursor = %d, want 0 after apply", m.commands.cursor)
	}
	view := m.commands.view(m)
	if !strings.Contains(view, "filter: t/zzz") || !strings.Contains(view, "(no commands match)") {
		t.Fatalf("applied filter view wrong:\n%s", view)
	}

	// A different query: only one row, so the cursor cannot move past it.
	m.commands.filter = "t/uptime"
	m.commands.cursor = 0
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.commands.cursor != 0 {
		t.Fatalf("cursor moved past the only match: %d", m.commands.cursor)
	}
	if view = m.commands.view(m); strings.Contains(view, "deploy web") {
		t.Fatalf("filtered list shows a non-match:\n%s", view)
	}

	// Editing a command while filtered keeps the filter across the round trip.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	if m.commands.step != cmdName {
		t.Fatalf("a while filtered: step = %d, want the name editor", m.commands.step)
	}
	if !m.commandsBack() {
		t.Fatal("Esc from the editor should be handled by the page")
	}
	if m.commands.step != cmdList || m.commands.filter != "t/uptime" {
		t.Fatalf("round trip lost the filter: step=%d filter=%q", m.commands.step, m.commands.filter)
	}
}

// While the box is open the keys belong to it: typing "a" narrows the
// search instead of opening the add editor.
func TestCommandsSearchSwallowsShortcuts(t *testing.T) {
	m := searchCommandsModel(t)
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	typeKeys(m, "a")
	if m.commands.step != cmdList || !m.commands.searching {
		t.Fatalf("typing a left the search: step=%d searching=%v", m.commands.step, m.commands.searching)
	}
	if got := m.commands.input.Value(); got != "a" {
		t.Fatalf("input = %q, want a", got)
	}
	// "a" appears in two titles/commands ("deploy web", "restart nginx").
	if got := len(m.commands.visible(m.store.Data())); got != 2 {
		t.Fatalf("visible = %d, want 2", got)
	}
}

// Esc cancels an open search and clears an applied filter; with nothing to
// clear it steps back off the page instead.
func TestCommandsSearchEscClears(t *testing.T) {
	m := searchCommandsModel(t)
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	typeKeys(m, "t/uptime")
	m.commands.cursor = 0

	// Esc while searching: cancel, back to the full list, still on the page.
	if !m.commandsBack() {
		t.Fatal("Esc while searching should be handled by the page")
	}
	if m.commands.searching || m.commands.filter != "" || m.commands.cursor != 0 {
		t.Fatalf("cancel left state: searching=%v filter=%q cursor=%d",
			m.commands.searching, m.commands.filter, m.commands.cursor)
	}
	if got := len(m.commands.visible(m.store.Data())); got != 4 {
		t.Fatalf("visible after cancel = %d, want 4", got)
	}

	// Applied filter, then Esc: clears it and stays on the page.
	m.commands.filter = "t/uptime"
	if !m.commandsBack() {
		t.Fatal("Esc with an applied filter should be handled by the page")
	}
	if m.commands.filter != "" {
		t.Fatalf("filter = %q, want cleared", m.commands.filter)
	}
	if got := len(m.commands.visible(m.store.Data())); got != 4 {
		t.Fatalf("visible after clear = %d, want 4", got)
	}

	// Nothing left to clear: the page lets the key through so esc can leave.
	if m.commandsBack() {
		t.Fatal("Esc with no search should fall through to leaving the page")
	}

	// End to end through Update: the second esc really leaves once the
	// first one cleared and the double-esc window has lapsed.
	m.commands.filter = "uptime"
	m.lastEsc = time.Time{}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.commands.filter != "" {
		t.Fatalf("escalated filter = %q", m.commands.filter)
	}
	if m.page != pageCommands {
		t.Fatalf("page = %v, want to stay on commands", m.page)
	}
	m.lastEsc = time.Time{}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.page != pageHome {
		t.Fatalf("page = %v, want home after the filter was cleared", m.page)
	}
}
