package tui

import (
	"fmt"
	"time"

	tea "github.com/charmbracelet/bubbletea"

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

// protocolOrder is the left/right cycle for the Settings protocol field.
var protocolOrder = []string{"tcp", "ws", "grpc", "wsn", "http", "udp"}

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
	notice      string
	confirmQuit bool

	// waiting funnels async results back into the tea loop; awaitMsg re-arms
	// itself until a terminal msg (done/err) arrives.
	waiting chan tea.Msg
}

// NewModel returns the initial (locked Boot-page) model for the vault at
// vaultPath. The store is opened by Update on a successful password.
func NewModel(vaultPath string) *Model {
	return &Model{
		vaultPath: vaultPath,
		page:      pageBoot,
		boot:      bootState{input: newInput("vault password", true)},
		home:      homeState{cursor: 0},
		waiting:   make(chan tea.Msg, 16),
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

// protocol returns the active protocol preference (status bar, plan T20).
func (m *Model) protocol() string {
	if p, ok := m.selectedProfile(); ok && p.Protocol != "" {
		return p.Protocol
	}
	return "none"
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
		return statusStyle.Render("vault locked")
	}
	var body string
	switch m.page {
	case pageBoot:
		body = m.boot.view()
	case pageHome:
		body = m.home.view(m)
	case pageProfiles:
		body = m.profiles.view()
	case pageSessions:
		body = m.sessions.view(m)
	case pageSessionView:
		body = m.view.view()
	case pageFiles:
		body = m.files.view()
	case pageSync:
		body = m.sync.view()
	case pageVault:
		body = m.vaultPage.view()
	case pageSettings:
		body = m.settingsView()
	default:
		body = "unknown page"
	}
	return body + "\n" + m.statusBar()
}

func (m *Model) statusBar() string {
	if m.store == nil {
		return statusStyle.Render("vault locked")
	}
	name := "-"
	if p, ok := m.selectedProfile(); ok {
		name = p.Name
	}
	s := fmt.Sprintf("%s · %s · vault unlocked", name, m.protocol())
	if m.notice != "" {
		s += "  |  " + m.notice
	}
	return statusStyle.Render(s)
}

// writerFunc adapts a func to io.Writer (async progress → tea msgs).
type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// nowUTC is a tiny seam for timestamped records.
func nowUTC() time.Time { return time.Now().UTC() }
