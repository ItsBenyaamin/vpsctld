package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vpscontroller/internal/vault"
)

type page int

const (
	pageBoot page = iota
	pageHome
	pageProfiles
	pageSessions
	pageSessionView
	pageFiles
	pageSync
	pageVault
	pageSettings
)

// navItem is one sidebar entry — THE menu. digit is the sidebar-only shortcut
// (0 = none; Home has none).
type navItem struct {
	label string
	digit rune
}

var navItems = []navItem{
	{"Home", 0},
	{"New Shell", '1'},
	{"New Run", '2'},
	{"Files", '3'},
	{"Sessions", '4'},
	{"Sync", '5'},
	{"Vault", '6'},
	{"Settings", '7'},
	{"Quit", '8'},
}

// Model is the root TUI state (one page at a time, plan T20).
type Model struct {
	vaultPath string
	store     *vault.Store
	pass      string // vault password — kept to derive verifiers on demand

	page        page
	boot        bootState
	profiles    profilesState
	sessions    sessionsState
	view        sessionViewState
	files       filesState
	sync        syncState
	vaultPage   vaultState
	settings    settingsState
	notice      string
	confirmQuit bool
	quitConfirm bool // Quit-menu confirmation dialog

	width  int
	height int

	sidebarCursor  int  // navItems index the sidebar cursor sits on
	contentFocused bool // true = keys go to the page, false = sidebar
	lastEsc        time.Time

	// waiting funnels async results back into the tea loop; awaitMsg re-arms
	// itself until a terminal msg (done/err) arrives.
	waiting chan tea.Msg
}

// NewModel returns the initial (locked Boot-page) model for the vault at
// vaultPath. The store is opened by Update on a successful password.
func NewModel(vaultPath string) *Model {
	return &Model{
		vaultPath:      vaultPath,
		page:           pageBoot,
		boot:           bootState{input: newInput("vault password", true)},
		sidebarCursor:  0,
		contentFocused: false,
		waiting:        make(chan tea.Msg, 16),
	}
}

// RunApp is the exported entry (plan T20): opens the alt-screen program for
// the user's vault. Deviation from the plan's (store, password) signature —
// Boot must prompt, so the path alone suffices.
func RunApp(vaultPath string) error {
	p := tea.NewProgram(NewModel(vaultPath), tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func (m *Model) selectedProfile() (vault.Profile, bool) {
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

func (m *Model) closeStore() {
	if m.store != nil {
		m.sync.stopServe()
		m.store.Close()
		// Keep the pointer so a final View/FinalModel can still read the
		// (closed) body; Save returns ErrClosed, reads are fine.
	}
}

// awaitMsg receives the next message from the async funnel. Handlers that
// get a non-terminal msg re-arm it themselves (ponytail: no self-renewing
// Cmd — explicit re-arm keeps the flow readable).
func (m *Model) awaitMsg() tea.Cmd {
	return func() tea.Msg { return <-m.waiting }
}

type doneMsg struct{}

type errMsg struct{ err error }

type noticeMsg string

// runOutputMsg carries remote stdout bytes into the sessionview (test hook).
type runOutputMsg struct{ data []byte }

// shellOwnsKeys reports whether the embedded live shell has the terminal —
// esc/tab then go to the remote program, not the global handlers.
func (m *Model) shellOwnsKeys() bool {
	return m.page == pageSessionView && m.view.mode == svShell && m.view.shellActive
}

// pageBack runs the page's one-step-back action (close filter, previous
// wizard step, stop serving…). Returns false when the page has nothing to
// step back to — the caller then exits the page.
func (m *Model) pageBack() bool {
	switch m.page {
	case pageSessions:
		if m.sessions.filtering {
			m.sessions.filtering = false
			m.sessions.input.SetValue("")
			return true
		}
	case pageFiles:
		return m.filesBack()
	case pageVault:
		return m.vaultBack()
	case pageSync:
		return m.syncBack()
	case pageSessionView:
		return m.sessionBack()
	}
	return false
}

func (m *Model) Init() tea.Cmd {
	return tea.Batch(m.boot.input.Focus(), m.awaitMsg())
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case noticeMsg:
		m.notice = string(msg)
		return m, nil
	case errMsg:
		m.notice = msg.err.Error()
		return m, nil
	case doneMsg:
		m.notice = "done"
		return m, nil
	case profileAddedMsg:
		m.applyProfileAdded(msg.p)
		return m, nil
	case tea.KeyMsg:
		// Quit-menu confirmation: y quits, n/Esc cancels.
		if m.quitConfirm {
			switch msg.Type {
			case tea.KeyRunes:
				if len(msg.Runes) == 1 && msg.Runes[0] == 'y' {
					m.closeStore()
					return m, tea.Quit
				}
				if len(msg.Runes) == 1 && msg.Runes[0] == 'n' {
					m.quitConfirm = false
					return m, nil
				}
			case tea.KeyEsc, tea.KeyEnter:
				m.quitConfirm = false
				return m, nil
			}
			return m, nil
		}
		// ctrl+c: confirm inside a session (incl. live shell), else quit.
		if msg.Type == tea.KeyCtrlC {
			if m.page == pageSessionView {
				if !m.confirmQuit {
					m.confirmQuit = true
					m.notice = "quit? press ctrl+c again to confirm, esc to cancel"
					return m, nil
				}
				// Second ctrl+c: confirmed — close the shell and quit.
				m.confirmQuit = false
				m.endSessionView()
				m.closeStore()
				return m, tea.Quit
			}
			m.closeStore()
			return m, tea.Quit
		}
		// esc: step back one; two quick escs exit the page. The live
		// shell owns esc (sent to the remote program).
		if msg.Type == tea.KeyEsc && !m.shellOwnsKeys() {
			if m.confirmQuit {
				m.confirmQuit = false
				m.notice = ""
				return m, nil
			}
			if m.page == pageBoot || m.page == pageHome {
				return m, nil
			}
			// Two escs within 400ms → exit the page entirely.
			now := time.Now()
			if !m.lastEsc.IsZero() && now.Sub(m.lastEsc) < 400*time.Millisecond {
				m.lastEsc = time.Time{}
				m.goHome()
				return m, nil
			}
			m.lastEsc = now
			// First esc: page-specific back-step if available.
			if m.pageBack() {
				return m, nil
			}
			m.goHome()
			return m, nil
		}
		// tab: toggle focus sidebar ↔ content (not during a live session —
		// the remote program may own tab).
		if msg.Type == tea.KeyTab && m.page != pageBoot && !m.shellOwnsKeys() {
			m.contentFocused = !m.contentFocused
			return m, nil
		}
		// Sidebar keys when focused (not Boot, not sessionview — the dial
		// dialog and live shell keep content focus).
		if !m.contentFocused && m.page != pageBoot && m.page != pageSessionView {
			switch msg.Type {
			case tea.KeyUp:
				if m.sidebarCursor > 0 {
					m.sidebarCursor--
				}
				return m, nil
			case tea.KeyDown:
				if m.sidebarCursor < len(navItems)-1 {
					m.sidebarCursor++
				}
				return m, nil
			case tea.KeyEnter:
				return m.activateNav(m.sidebarCursor)
			case tea.KeyLeft:
				if m.sidebarCursor == 0 {
					m.cycleProfile(-1)
				}
				return m, nil
			case tea.KeyRight:
				if m.sidebarCursor == 0 {
					m.cycleProfile(1)
				}
				return m, nil
			}
			// Digit shortcuts 1–8 (sidebar-only; content inputs keep digits).
			if msg.Type == tea.KeyRunes && len(msg.Runes) == 1 {
				for i, item := range navItems {
					if item.digit != 0 && msg.Runes[0] == item.digit {
						m.sidebarCursor = i
						return m.activateNav(i)
					}
				}
			}
		}
	}
	// Page routing.
	switch m.page {
	case pageBoot:
		return m.updateBoot(msg)
	case pageHome:
		return m, nil
	case pageProfiles:
		return m.updateProfiles(msg)
	case pageSessions:
		return m.updateSessions(msg)
	case pageSessionView:
		return m.updateSessionView(msg)
	case pageFiles:
		return m.updateFiles(msg)
	case pageSync:
		return m.updateSync(msg)
	case pageVault:
		return m.updateVault(msg)
	case pageSettings:
		return m.updateSettings(msg)
	}
	return m, nil
}

func (m *Model) View() string {
	// closeStore nils the store; bubbletea may still call View once more on
	// the way out — don't panic.
	if m.store == nil && m.page != pageBoot {
		return m.statusBarWidth()
	}
	if m.page == pageBoot {
		return m.boot.view(m.width, m.height)
	}
	if m.quitConfirm {
		return m.layout(m.quitConfirmView())
	}
	var content string
	switch m.page {
	case pageHome:
		content = m.homeView()
	case pageProfiles:
		content = m.profiles.view()
	case pageSessions:
		content = m.sessions.view(m)
	case pageSessionView:
		content = m.view.view()
	case pageFiles:
		content = m.files.view()
	case pageSync:
		content = m.sync.view()
	case pageVault:
		content = m.vaultPage.view()
	case pageSettings:
		content = m.settingsView()
	default:
		content = "unknown page"
	}
	return m.layout(content)
}

// layout joins the sidebar and content pane and appends the status bar.
// The live shell pane is the PTY: no title, no padding — the transcript
// tail fills the height.
func (m *Model) layout(content string) string {
	h := m.height - 1 // one row for the status bar
	if h < 1 {
		h = 1
	}
	w := m.width
	if w < 1 {
		w = 80
	}
	side := m.sidebar()
	sideW := lipgloss.Width(side)
	if sideW >= w {
		sideW = w - 1
	}
	contentW := w - sideW

	if m.page == pageSessionView && m.view.mode == svShell && m.view.dialPhase == dialNone {
		// Pure PTY pane: truncate the transcript tail to the pane height,
		// no padding, no title — the page IS the shell.
		text := string(m.view.transcript())
		lines := splitTail(text, h)
		contentStyle := lipgloss.NewStyle().Width(contentW).Height(h)
		body := lipgloss.JoinHorizontal(lipgloss.Top, side, contentStyle.Render(lines))
		return lipgloss.NewStyle().Width(w).Height(h).Render(body) + "\n" + m.statusBar()
	}

	contentStyle := lipgloss.NewStyle().Width(contentW).Height(h).Padding(1, 2)
	body := lipgloss.JoinHorizontal(lipgloss.Top, side, contentStyle.Render(content))
	return lipgloss.NewStyle().Width(w).Height(h).Render(body) + "\n" + m.statusBar()
}

// splitTail returns the last maxLines lines of text (for the PTY pane).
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

func (m *Model) quitConfirmView() string {
	out := titleStyle.Render("quit vpsctl?") + "\n\n"
	out += "  " + selStyle.Render("> y  quit") + "\n"
	out += "  n  cancel\n"
	out += "\n" + hintJoin(hint("y", "quit"), hint("n/Esc", "cancel"))
	return out
}

// goHome returns to the Home dashboard with the sidebar focused. The
// sidebar cursor is intentionally NOT reset — esc keeps the item you
// entered from selected.
func (m *Model) goHome() {
	m.page = pageHome
	m.contentFocused = false
}

// activateNav runs the action for navItems[idx]. Called from the sidebar
// (Enter or digit shortcut).
func (m *Model) activateNav(idx int) (tea.Model, tea.Cmd) {
	switch navItems[idx].label {
	case "Home":
		m.goHome()
	case "New Shell":
		if _, ok := m.selectedProfile(); !ok {
			m.notice = "no profile — enroll one first"
			return m, nil
		}
		return m, m.beginSessionView(svShell)
	case "New Run":
		if _, ok := m.selectedProfile(); !ok {
			m.notice = "no profile — enroll one first"
			return m, nil
		}
		return m, m.beginSessionView(svRun)
	case "Files":
		m.beginFiles()
		m.page = pageFiles
		m.contentFocused = true
	case "Sessions":
		m.sessions.filter = ""
		m.sessions.filtering = false
		m.sessions.cursor = 0
		m.page = pageSessions
		m.contentFocused = true
	case "Sync":
		m.beginSync()
		m.page = pageSync
		m.contentFocused = true
	case "Vault":
		m.beginVault()
		m.page = pageVault
		m.contentFocused = true
	case "Settings":
		dir := ""
		if m.store != nil {
			dir = m.store.Data().Settings.DownloadDir
		}
		m.settings.input = newInput("download dir", false)
		m.settings.input.SetValue(dir)
		m.settings.input.Focus()
		m.page = pageSettings
		m.contentFocused = true
	case "Quit":
		m.quitConfirm = true
	}
	return m, nil
}

func (m *Model) sidebar() string {
	out := titleStyle.Render("vpsctl") + "\n\n"
	for i, item := range navItems {
		label := "  " + item.label
		if item.digit != 0 {
			label = fmt.Sprintf("  %c %s", item.digit, item.label)
		}
		switch {
		case i == m.sidebarCursor:
			out += selStyle.Render(">"+label[1:]) + "\n"
		case item.label == "Quit":
			out += dimStyle.Render(label) + "\n"
		default:
			out += label + "\n"
		}
	}
	out += "\n" + hintJoin(hint("Tab", "focus"), hint("Esc", "home"))
	h := m.height - 1
	if h < 4 {
		h = 4
	}
	return sidebarStyle.Copy().Height(h).Render(out)
}

func (m *Model) statusBar() string {
	if m.store == nil {
		return m.statusBarWidth("vault locked")
	}
	name := "-"
	if p, ok := m.selectedProfile(); ok {
		name = p.Name
	}
	focus := "sidebar"
	if m.contentFocused || m.shellOwnsKeys() {
		focus = "content"
	}
	s := fmt.Sprintf("%s · %s · vault unlocked", name, focus)
	if m.notice != "" {
		s += "  |  " + m.notice
	}
	return m.statusBarWidth(s)
}

// statusBarWidth renders the status line across the full terminal width
// (white background, black text).
func (m *Model) statusBarWidth(s ...string) string {
	text := ""
	if len(s) > 0 {
		text = s[0]
	}
	w := m.width
	if w < 1 {
		w = 80
	}
	return statusStyle.Copy().Width(w).Render(text)
}

// writerFunc adapts a func to io.Writer (async progress → tea msgs).
type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// nowUTC is a tiny seam for timestamped records.
func nowUTC() time.Time { return time.Now().UTC() }
