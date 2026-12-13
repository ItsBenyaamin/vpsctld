package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/display"
	"vpscontroller/internal/vault"
)

type page int

const (
	pageBoot page = iota
	pageHome
	pageProfiles
	pageSessionView
	pageCommands
	pageFiles
	pageSync
	pageVault
	pageSettings
)

// pageDef is one page's three hooks in one place: update routes keys and
// async messages, view renders the content pane, back is the one-esc
// step-back (nil = nothing to step back to — the first esc goes home).
// Adding a page is one table row; nothing else in app.go enumerates pages.
type pageDef struct {
	update func(m *model, msg tea.Msg) (tea.Model, tea.Cmd)
	view   func(m *model) string
	back   func(m *model) bool
}

var pageDefs = map[page]pageDef{
	pageBoot: {update: (*model).updateBoot}, // boot renders outside the sidebar layout
	pageHome: {view: (*model).homeView},
	pageProfiles: {update: (*model).updateProfiles, view: func(m *model) string { return m.profiles.view(m) },
		back: func(m *model) bool {
			if m.profiles.deleteModal {
				m.profiles.deleteModal = false
				m.lastEsc = time.Time{} // closing a modal isn't a page step
				return true
			}
			return false
		}},
	pageSessionView: {update: (*model).updateSessionView, view: func(m *model) string { return m.view.view(m) }, back: (*model).sessionBack},
	pageCommands:    {update: (*model).updateCommands, view: func(m *model) string { return m.commands.view(m) }, back: (*model).commandsBack},
	pageFiles:       {update: (*model).updateFiles, view: func(m *model) string { return m.files.view(m) }, back: (*model).filesBack},
	pageSync:        {update: (*model).updateSync, view: func(m *model) string { return m.sync.view(m) }, back: (*model).syncBack},
	pageVault:       {update: (*model).updateVault, view: func(m *model) string { return m.vaultPage.view(m) }, back: (*model).vaultBack},
	pageSettings:    {update: (*model).updateSettings, view: (*model).settingsView, back: (*model).settingsBack},
}

// navItem is one sidebar entry — THE menu. digit is the sidebar-only
// shortcut (0 = none). Home is not a menu item: it is the esc landing page.
type navItem struct {
	label string
	digit rune
}

var navItems = []navItem{
	{label: "New Shell", digit: '1'},
	{label: "New Run", digit: '2'},
	{label: "Commands", digit: '3'},
	{label: "Files", digit: '4'},
	{label: "Sync", digit: '5'},
	{label: "Settings", digit: '6'},
	{label: "Profiles", digit: '7'},
	{label: "Quit", digit: '8'},
}

// model is the root TUI state (one page at a time).
type model struct {
	vaultPath string
	store     *vault.Store

	page           page
	boot           bootState
	profiles       profilesState
	view           sessionViewState
	files          filesState
	commands       commandsState
	sync           syncState
	vaultPage      vaultState
	settings       settingsState
	settingsReturn bool            // Vault was opened from Settings — esc returns there
	pathComp       completionState // Tab completion in local path inputs
	notice         string          // info only ("settings saved", …)
	pageErr        string          // error rendered inline in the content pane
	quitConfirm    bool            // quit-confirmation modal
	quitSel        selectState

	width  int
	height int

	sidebarCursor  int  // navItems index the sidebar cursor sits on
	sidebarVisible bool // true = sidebar rendered; false = content full-width
	contentFocused bool // true = keys go to the page, false = sidebar
	lastEsc        time.Time
	sessEpoch      int // session generation counter (stale-async guard)

	// Display-only activity tracking for the home dashboard: the last
	// completed session/run this launch (transport pin, output bytes,
	// duration) plus per-command output sizes for the sparkline.
	lastTransport string
	lastMode      string
	lastBytes     int64
	lastDuration  time.Duration
	activityBytes []int64

	// waiting funnels async results back into the tea loop; awaitMsg re-arms
	// itself until a terminal msg (done/err) arrives.
	waiting chan tea.Msg

	// prog is the live program — the shell handover releases/restores the
	// terminal through it (nil in unit tests → handover refused).
	prog *tea.Program
}

// newModel returns the initial (locked Boot-page) model for the vault at
// vaultPath. The store is opened by Update on a successful password.
func newModel(vaultPath string) *model {
	return &model{
		vaultPath:      vaultPath,
		page:           pageBoot,
		boot:           bootState{input: newInput("vault password", true)},
		sidebarCursor:  0,
		sidebarVisible: true,
		contentFocused: false,
		waiting:        make(chan tea.Msg, 16),
	}
}

// RunApp is the exported entry: opens the alt-screen program for
// the user's vault. Deviation from the plan's (store, password) signature —
// Boot must prompt, so the path alone suffices.
func RunApp(vaultPath string) error {
	model := newModel(vaultPath)
	p := tea.NewProgram(model, tea.WithAltScreen())
	model.prog = p
	_, err := p.Run()
	return err
}

func (m *model) selectedProfile() (vault.Profile, bool) {
	if m.store == nil {
		return vault.Profile{}, false
	}
	d := m.store.Data()
	name := d.Settings.DefaultProfile
	if name == "" && len(d.Profiles) > 0 {
		return d.Profiles[0], true
	}
	for _, p := range d.Profiles {
		if p.Name == name || p.ID == name {
			return p, true
		}
	}
	return vault.Profile{}, false
}

// verifierFor derives the connection verifier from the profile's OWN
// connection passphrase and salt — the same inputs `vpsctl` uses
// (cmd/vpsctl authKDF). Never the vault unlock password: that only opens
// this machine's vault and is unrelated to the server's verifier.
func verifierFor(p vault.Profile) []byte {
	return auth.KDF(string(p.Passphrase), p.Salt)
}

// openQuitConfirm raises the quit-confirmation modal (sidebar Quit, digit
// 8, or ctrl+c outside a session).
func (m *model) openQuitConfirm() {
	m.quitConfirm = true
	m.quitSel = newSelect("quit vpsctl?", "Cancel", "Quit")
}

// saveStore persists the vault and surfaces a failure inline (pageErr,
// rendered in the content pane) instead of swallowing it (M8b): a silently
// lost save looks exactly like a successful one until the next unlock.
// Callers that must only report success after a good save (settings.go)
// check the error themselves.
func (m *model) saveStore() {
	if m.store == nil {
		return
	}
	if err := m.store.Save(); err != nil {
		m.pageErr = "vault save failed: " + err.Error()
	}
}

func (m *model) closeStore() {
	m.files.cancelTransfer() // abort any in-flight zip/transfer
	if m.store != nil {
		m.files.discardArchive() // don't leave a zipped folder in /tmp
		m.sync.stopServe()
		m.store.Close()
		// Keep the pointer so a final View/FinalModel can still read the
		// (closed) body; Save returns ErrClosed, reads are fine.
	}
}

// awaitMsg receives the next message from the async funnel. Handlers that
// get a non-terminal msg re-arm it themselves (ponytail: no self-renewing
// Cmd — explicit re-arm keeps the flow readable).
func (m *model) awaitMsg() tea.Cmd {
	return func() tea.Msg { return <-m.waiting }
}

type errMsg struct{ err error }

// pageBack runs the page's one-step-back action (close filter, previous
// wizard step, stop serving…) via its pageDef. Returns false when the page
// has nothing to step back to — the caller then exits the page.
func (m *model) pageBack() bool {
	if def, ok := pageDefs[m.page]; ok && def.back != nil {
		return def.back(m)
	}
	return false
}

func (m *model) Init() tea.Cmd {
	return tea.Batch(m.boot.input.Focus(), m.awaitMsg())
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case errMsg:
		// Errors render inline in the content pane, never the status bar.
		m.pageErr = msg.err.Error()
		return m, nil
	case profileAddedMsg:
		m.applyProfileAdded(msg.p)
		return m, nil
	case tea.KeyMsg:
		if m.quitConfirm {
			return m.updateQuitModal(msg)
		}
		if mm, cmd, handled := m.updateGlobalKey(msg); handled {
			return mm, cmd
		}
	}
	// Page routing — one table (pageDefs); unknown pages are inert.
	if def, ok := pageDefs[m.page]; ok && def.update != nil {
		return def.update(m, msg)
	}
	return m, nil
}

// updateQuitModal handles keys while the quit confirmation is open:
// Enter/y quits, Esc/n cancels, and a second ctrl+c confirms.
func (m *model) updateQuitModal(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyCtrlC:
		m.closeStore()
		return m, tea.Quit
	case tea.KeyEsc:
		m.quitConfirm = false
		return m, nil
	case tea.KeyRunes:
		if len(msg.Runes) == 1 {
			switch msg.Runes[0] {
			case 'y':
				m.closeStore()
				return m, tea.Quit
			case 'n':
				m.quitConfirm = false
				return m, nil
			}
		}
	}
	if m.quitSel.move(msg) {
		return m, nil
	}
	if msg.Type == tea.KeyEnter {
		if m.quitSel.chosen() == "Quit" {
			m.closeStore()
			return m, tea.Quit
		}
		m.quitConfirm = false
		return m, nil
	}
	return m, nil
}

// updateGlobalKey handles keys that apply on every page: ctrl+c, esc, tab
// focus, and the sidebar nav keys. Reports whether the key was consumed.
func (m *model) updateGlobalKey(msg tea.KeyMsg) (tea.Model, tea.Cmd, bool) {
	canNav := m.page != pageBoot && m.page != pageSessionView
	// ctrl+c: inside a session open the disconnect confirm (second
	// ctrl+c dismisses it), else quit the app (standard terminal key —
	// the *menu* Quit entry is the one that asks first, as a modal).
	if msg.Type == tea.KeyCtrlC {
		if m.page == pageSessionView && m.view.palette != nil {
			m.view.palette = nil
			return m, nil, true
		}
		if m.page == pageSessionView {
			if m.view.disconnectModal {
				m.view.disconnectModal = false
				return m, nil, true
			}
			m.view.disconnectModal = true
			m.view.disconnectSel = newSelect("disconnect?", "Cancel", "Disconnect")
			return m, nil, true
		}
		m.closeStore()
		return m, tea.Quit, true
	}
	// esc: step back one; two quick escs exit the page.
	if msg.Type == tea.KeyEsc {
		if m.page == pageBoot || m.page == pageHome {
			return m, nil, true
		}
		// Two escs within 400ms → exit the page entirely.
		now := time.Now()
		if !m.lastEsc.IsZero() && now.Sub(m.lastEsc) < 400*time.Millisecond {
			m.lastEsc = time.Time{}
			m.leavePage()
			return m, nil, true
		}
		m.lastEsc = now
		// First esc: page-specific back-step if available.
		if m.pageBack() {
			return m, nil, true
		}
		m.goHome()
		return m, nil, true
	}
	// ctrl+b: toggle the sidebar (never Boot; in a live session it belongs
	// to the shell — readline uses it for backward-char).
	if msg.Type == tea.KeyCtrlB && canNav {
		m.sidebarVisible = !m.sidebarVisible
		return m, nil, true
	}
	// tab: path completion, nothing else. Focus does NOT toggle here — tab
	// collided with too many pages to stay a global binding. The sidebar is
	// reached with esc (one esc lands home with it focused) or a digit.
	// On Boot and the session REPL tab is left to the page, so the live
	// shell keeps its own completion.
	if (msg.Type == tea.KeyTab || msg.Type == tea.KeyShiftTab) && canNav {
		if ti := m.pathInput(); ti != nil {
			m.pathComplete(ti)
		}
		return m, nil, true
	}
	// Sidebar keys when focused (not Boot, not sessionview — the dial
	// dialog and live shell keep content focus). A hidden sidebar consumes
	// no nav keys: acting on an invisible cursor is a footgun.
	if !m.contentFocused && m.sidebarShown() && canNav {
		switch msg.Type {
		case tea.KeyUp:
			if m.sidebarCursor > 0 {
				m.sidebarCursor--
			}
			return m, nil, true
		case tea.KeyDown:
			if m.sidebarCursor < len(navItems)-1 {
				m.sidebarCursor++
			}
			return m, nil, true
		case tea.KeyEnter:
			mm, cmd := m.activateNav(m.sidebarCursor)
			return mm, cmd, true
		case tea.KeyLeft:
			m.cycleProfile(-1)
			return m, nil, true
		case tea.KeyRight:
			m.cycleProfile(1)
			return m, nil, true
		}
		// Digit shortcuts 1–8 (sidebar-only; content inputs keep digits).
		if msg.Type == tea.KeyRunes && len(msg.Runes) == 1 {
			if i := navIndexByDigit(msg.Runes[0]); i >= 0 {
				m.sidebarCursor = i
				mm, cmd := m.activateNav(i)
				return mm, cmd, true
			}
		}
	}
	return m, nil, false
}

func (m *model) View() string {
	// closeStore nils the store; bubbletea may still call View once more on
	// the way out — don't panic.
	if m.store == nil && m.page != pageBoot {
		return m.statusBarWidth()
	}
	if m.page == pageBoot {
		return m.boot.view(m.width, m.height)
	}
	if m.quitConfirm {
		return m.layout(m.dialog(m.quitSel.inner()))
	}
	var content string
	def, ok := pageDefs[m.page]
	if !ok || def.view == nil {
		content = "unknown page"
	} else {
		content = def.view(m)
	}
	// Inline error (never the status bar).
	if m.pageErr != "" {
		content += "\n\n" + errStyle.Render(display.Text(m.pageErr))
	}
	return m.layout(content)
}

// sidebarTotalW is the rendered width of the sidebar nav panel
// (panel borders + padding included).
const sidebarTotalW = 30

// sidebarShown is the effective sidebar visibility: the user's Ctrl+B
// toggle AND a terminal wide enough to afford it (≥60 cols; below that
// the sidebar auto-hides per DESIGN.md small-terminal rules). An
// unknown size (width 0, unit tests) keeps the toggled state.
func (m *model) sidebarShown() bool {
	if m.width >= 1 && m.width < 60 {
		return false
	}
	return m.sidebarVisible
}

// smallTerminal reports a cramped terminal: reduced padding, stacked
// home panels, auto-hidden sidebar.
func (m *model) smallTerminal() bool {
	return (m.width >= 1 && m.width < 60) || (m.height >= 1 && m.height < 15)
}

// contentPad is the content pane's horizontal padding total (both sides)
// for the current terminal size.
func (m *model) contentPad() int {
	if m.smallTerminal() {
		return 2
	}
	return 4
}

// layout joins the sidebar and content pane and appends the status bar.
// When the sidebar is hidden (Ctrl+B or auto-hidden), content takes the
// full width.
func (m *model) layout(content string) string {
	h := m.height - 1 // one row for the status bar
	if h < 1 {
		h = 1
	}
	w := m.width
	if w < 1 {
		w = 80
	}
	contentStyle := lipgloss.NewStyle().Width(w).Height(h)
	if m.smallTerminal() {
		contentStyle = contentStyle.Padding(0, 1)
	} else {
		contentStyle = contentStyle.Padding(1, 2)
	}
	if !m.sidebarShown() {
		return lipgloss.NewStyle().Width(w).Height(h).Render(contentStyle.Render(content)) + "\n" + m.statusBar()
	}
	side := m.sidebar()
	sideW := lipgloss.Width(side)
	if sideW >= w {
		sideW = w - 1
	}
	contentStyle = contentStyle.Width(w - sideW)
	body := lipgloss.JoinHorizontal(lipgloss.Top, side, contentStyle.Render(content))
	return lipgloss.NewStyle().Width(w).Height(h).Render(body) + "\n" + m.statusBar()
}

// splitTail returns the last maxLines lines of text (REPL pane fitting).
func splitTail(text string, maxLines int) string {
	if maxLines <= 0 {
		return text
	}
	lines := strings.Split(text, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n")
}

// goHome returns to the Home dashboard with the sidebar focused. The
// sidebar cursor is intentionally NOT reset — esc keeps the item you
// entered from selected.
func (m *model) goHome() {
	m.page = pageHome
	m.contentFocused = false
	m.pageErr = ""
	m.settingsReturn = false
}

// leavePage is the "exit this page" path. A page opened from Settings
// (Vault) returns to Settings instead of jumping all the way home.
func (m *model) leavePage() {
	if m.page == pageFiles {
		m.files.cancelTransfer() // page exit aborts the transfer
		m.files.discardArchive()
	}
	if m.page == pageVault && m.settingsReturn {
		m.settingsReturn = false
		m.beginSettings()
		m.page = pageSettings
		m.contentFocused = true
		return
	}
	m.goHome()
}

// navIndexByDigit returns the navItems index for a digit shortcut, or -1.
func navIndexByDigit(r rune) int {
	for i, item := range navItems {
		if item.digit != 0 && r == item.digit {
			return i
		}
	}
	return -1
}

// activateNav runs the action for navItems[idx]. Called from the sidebar
// (Enter or digit shortcut).
func (m *model) activateNav(idx int) (tea.Model, tea.Cmd) {
	m.pageErr = ""
	switch navItems[idx].label {
	case "New Shell":
		if _, ok := m.selectedProfile(); !ok {
			m.pageErr = "no profile — enroll one first"
			return m, nil
		}
		return m, m.beginSessionView(svShell)
	case "New Run":
		if _, ok := m.selectedProfile(); !ok {
			m.pageErr = "no profile — enroll one first"
			return m, nil
		}
		return m, m.beginSessionView(svRun)
	case "Commands":
		m.commands = commandsState{}
		m.page = pageCommands
		m.contentFocused = true
	case "Files":
		m.beginFiles()
		m.page = pageFiles
		m.contentFocused = true
	case "Sync":
		m.beginSync()
		m.page = pageSync
		m.contentFocused = true
	case "Settings":
		m.beginSettings()
		m.page = pageSettings
		m.contentFocused = true
	case "Profiles":
		m.profiles.wizard = false
		m.profiles.deleteModal = false
		m.profiles.cursor = m.activeProfileIndex()
		m.pageErr = ""
		m.page = pageProfiles
		m.contentFocused = true
	case "Quit":
		m.openQuitConfirm()
	}
	return m, nil
}

func (m *model) sidebar() string {
	var b strings.Builder
	for i, item := range navItems {
		label := "  " + item.label
		if item.digit != 0 {
			label = fmt.Sprintf("  %c %s", item.digit, item.label)
		}
		switch {
		case i == m.sidebarCursor:
			// Selection bar (selBg full inner width) + ▸ marker — never
			// color alone. Quit keeps the bar; its label stays readable.
			b.WriteString(selBar("▸"+label[1:], sidebarTotalW-4) + "\n")
		case item.label == "Quit":
			b.WriteString(quitStyle.Render(label) + "\n")
		default:
			b.WriteString(label + "\n")
		}
	}
	b.WriteString("\n" + hint("↑↓", "select") + "\n" + hint("Enter", "open") + "\n" + hint("←/→", "profile"))
	h := m.height - 1
	if h < 4 {
		h = 4
	}
	return panel("vpsctl", b.String(), sidebarTotalW, h)
}

// pageLabel is the status-bar page name.
func (m *model) pageLabel() string {
	switch m.page {
	case pageBoot:
		return "boot"
	case pageHome:
		return "home"
	case pageProfiles:
		return "profiles"
	case pageSessionView:
		return "session"
	case pageCommands:
		return "commands"
	case pageFiles:
		return "files"
	case pageSync:
		return "sync"
	case pageVault:
		return "vault"
	case pageSettings:
		return "settings"
	}
	return "?"
}

func (m *model) statusBar() string {
	if m.store == nil {
		return m.statusBarWidth("vault locked")
	}
	name := "-"
	if p, ok := m.selectedProfile(); ok {
		name = p.Name
	}
	focus := "sidebar"
	if m.contentFocused {
		focus = "content"
	}
	left := fmt.Sprintf("%s · %s · %s · vault unlocked", m.pageLabel(), name, focus)
	center := ""
	if m.notice != "" {
		center = display.Text(m.notice)
	}
	right := "Ctrl+B sidebar · Esc back"
	return m.statusBarWidth(statusLine(left, center, right, m.effectiveWidth()))
}

// effectiveWidth is the terminal width with the 80-col fallback used by
// layout/statusBarWidth when no size has been reported yet.
func (m *model) effectiveWidth() int {
	if m.width < 1 {
		return 80
	}
	return m.width
}

// statusLine composes the inverse status strip: left page/profile,
// centered transient notice, right key hints. The statusStyle padding
// (1 cell each side) is accounted for; on narrow widths the notice
// drops to a plain join rather than overflowing.
func statusLine(left, center, right string, w int) string {
	inner := w - 2 // statusStyle padding
	if inner < 10 {
		inner = 10
	}
	if center == "" {
		rw := lipgloss.Width(right)
		if lipgloss.Width(left)+2+rw > inner {
			// Too narrow for hints: keep page/profile intact.
			return padRight(truncatePlain(left, inner), inner)
		}
		return padRight(left, inner-rw) + right
	}
	lw, cw, rw := lipgloss.Width(left), lipgloss.Width(center), lipgloss.Width(right)
	if lw+cw+rw+2 > inner {
		// No room for three zones: left + notice, hints truncated away.
		s := left + "  |  " + center
		if lipgloss.Width(s) > inner {
			s = truncatePlain(s, inner)
		}
		return padRight(s, inner)
	}
	cx := (inner - cw) / 2
	if cx < lw+1 {
		cx = lw + 1
	}
	s := padRight(left, cx) + center
	s = padRight(s, inner-rw) + right
	return s
}

// statusBarWidth renders the status line across the full terminal width
// (white background, black text).
func (m *model) statusBarWidth(s ...string) string {
	text := ""
	if len(s) > 0 {
		text = s[0]
	}
	w := m.width
	if w < 1 {
		w = 80
	}
	return statusStyle.Width(w).Render(text)
}

// writerFunc adapts a func to io.Writer (async progress → tea msgs).
type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// paneSize returns the content pane's inner dimensions: sidebar
// (sidebarTotalW when shown), content padding and the status bar (1)
// subtracted. Used to fit REPL output and to center dialogs.
func (m *model) paneSize() (cols, rows int) {
	side := 0
	if m.sidebarShown() {
		side = sidebarTotalW
	}
	cols = m.width - side - m.contentPad()
	rows = m.height - 3
	if m.smallTerminal() {
		rows = m.height - 1
	}
	if cols < 20 {
		cols = 20
	}
	if rows < 5 {
		rows = 5
	}
	return cols, rows
}

// panelWidth is the width for a full-content panel: the pane width, or 0
// (natural width) when no terminal size is known yet (unit tests).
func (m *model) panelWidth() int {
	if m.width < 1 {
		return 0
	}
	cols, _ := m.paneSize()
	return cols
}

// dialog centers content in a bordered box in the middle of the content
// pane (select dialogs, disconnect confirm).
func (m *model) dialog(content string) string {
	cols, rows := m.paneSize()
	return lipgloss.Place(cols, rows, lipgloss.Center, lipgloss.Center, modalStyle.Render(content))
}

// dialogScaled is dialog with the modal box grown to 1.5x its natural width
// and height. Content-sized boxes around a single text input are cramped;
// this is used only for the command editor and the download-directory prompt.
func (m *model) dialogScaled(content string) string {
	base := modalStyle.Render(content)
	bw, bh := lipgloss.Width(base), lipgloss.Height(base)
	// lipgloss Width/Height cover padding but exclude the 1-cell border on
	// each side, so subtract the 2 cells of border to hit the target size.
	nw := (bw*3 + 1) / 2
	nh := (bh*3 + 1) / 2
	box := modalStyle.Width(nw - 2).Height(nh - 2).Render(content)
	cols, rows := m.paneSize()
	return lipgloss.Place(cols, rows, lipgloss.Center, lipgloss.Center, box)
}

// nowUTC is a tiny seam for timestamped records.
func nowUTC() time.Time { return time.Now().UTC() }
