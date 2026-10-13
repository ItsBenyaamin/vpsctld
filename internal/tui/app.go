package tui

import (
	"fmt"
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

// homeItems is the Home menu, one per 1–8 digit shortcut.
var homeItems = []string{"New Shell", "New Run", "Files", "Sessions", "Sync", "Vault", "Settings", "Quit"}

// Model is the root TUI state (one page at a time, plan T20).
type Model struct {
	vaultPath string
	store     *vault.Store
	pass      string // vault password — kept to derive verifiers on demand

	page        page
	boot        bootState
	home        homeState
	profiles    profilesState
	sessions    sessionsState
	view        sessionViewState
	files       filesState
	sync        syncState
	vaultPage   vaultState
	settings    settingsState
	notice      string
	confirmQuit bool

	width       int
	height      int
	sidebarOpen bool

	// waiting funnels async results back into the tea loop; awaitMsg re-arms
	// itself until a terminal msg (done/err) arrives.
	waiting chan tea.Msg
}

// NewModel returns the initial (locked Boot-page) model for the vault at
// vaultPath. The store is opened by Update on a successful password.
func NewModel(vaultPath string) *Model {
	return &Model{
		vaultPath:   vaultPath,
		page:        pageBoot,
		boot:        bootState{input: newInput("vault password", true)},
		home:        homeState{cursor: 0},
		sidebarOpen: true,
		waiting:     make(chan tea.Msg, 16),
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
		// ctrl+c: quit (confirm inside a session, plan T20).
		if msg.Type == tea.KeyCtrlC {
			if m.page == pageSessionView {
				m.confirmQuit = !m.confirmQuit
				if m.confirmQuit {
					m.notice = "quit? press ctrl+c again to confirm, esc to cancel"
					return m, nil
				}
				m.notice = ""
				return m, nil
			}
			m.closeStore()
			return m, tea.Quit
		}
		// esc: back one page (except Boot/Home = no-op).
		if msg.Type == tea.KeyEsc {
			if m.confirmQuit {
				m.confirmQuit = false
				m.notice = ""
				return m, nil
			}
			if m.page != pageBoot && m.page != pageHome {
				m.page = pageHome
				return m, nil
			}
			return m, nil
		}
		// tab: collapse/expand the sidebar (not during a live session —
		// the remote program may own tab).
		if msg.Type == tea.KeyTab && m.page != pageBoot && m.page != pageSessionView {
			m.sidebarOpen = !m.sidebarOpen
			return m, nil
		}
	}
	// Page routing.
	switch m.page {
	case pageBoot:
		return m.updateBoot(msg)
	case pageHome:
		return m.updateHome(msg)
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
	var content string
	switch m.page {
	case pageHome:
		content = m.home.view(m)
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
	h := m.height - 1 // one row for the status bar
	if h < 1 {
		h = 1
	}
	w := m.width
	if w < 1 {
		w = 80
	}
	var body string
	if m.page == pageSessionView {
		body = content // live PTY owns the window
	} else if m.sidebarOpen {
		side := m.sidebar()
		sideW := lipgloss.Width(side)
		if sideW >= w {
			sideW = w - 1
		}
		fill := lipgloss.NewStyle().Width(w - sideW).Height(h)
		body = lipgloss.JoinHorizontal(lipgloss.Top, side, fill.Render(content))
	} else {
		body = lipgloss.NewStyle().Width(w).Height(h).Render(content)
	}
	return lipgloss.NewStyle().Width(w).Height(h).Render(body) + "\n" + m.statusBar()
}

// sidebarItems pairs the sidebar labels with their home-menu digit index
// (-1 = no shortcut; Home has none).
var sidebarItems = []struct {
	label string
	home  int
}{
	{"Home", -1},
	{"New Shell", 0},
	{"New Run", 1},
	{"Files", 2},
	{"Sessions", 3},
	{"Sync", 4},
	{"Vault", 5},
	{"Settings", 6},
	{"Quit", 7},
}

func (m *Model) sidebarActive() int {
	switch m.page {
	case pageHome:
		return 0
	case pageSessionView:
		if m.view.mode == svShell {
			return 1
		}
		return 2
	case pageFiles:
		return 3
	case pageSessions:
		return 4
	case pageSync:
		return 5
	case pageVault:
		return 6
	case pageSettings:
		return 7
	}
	return -1
}

func (m *Model) sidebar() string {
	active := m.sidebarActive()
	out := titleStyle.Render("vpsctl") + "\n\n"
	for i, item := range sidebarItems {
		label := "  " + item.label
		if item.home >= 0 {
			label = fmt.Sprintf("  %d %s", item.home+1, item.label)
		}
		switch {
		case i == active:
			out += selStyle.Render(">"+label[1:]) + "\n"
		case item.label == "Quit":
			out += dimStyle.Render(label) + "\n"
		default:
			out += label + "\n"
		}
	}
	out += "\n" + dimStyle.Render("tab: sidebar")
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
	s := fmt.Sprintf("%s · auto · vault unlocked", name)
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
