package tui

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/client"
	"vpscontroller/internal/vault"
)

type svMode int

const (
	svShell svMode = iota
	svRun
	svReplay
)

// Dial-dialog phases (shared by shell and run; replay skips them).
const (
	dialNone  = iota // not in dial (replay, or after dial completes)
	dialAddr         // address: IP / Domain
	dialProto        // protocol: auto first, then transports
)

// sessionViewState: live shell (in-pane, fed via pipe), run (streamed via
// waiting-channel msgs), or replay (stored transcript). stdin goes only to
// the shell pipe / cmdInput — never the transcript recorder (spec §4.14).
type sessionViewState struct {
	mode     svMode
	rec      *transcriptRecorder
	cmdInput string
	replay   []byte
	name     string
	exitCode int
	done     bool
	cmd      string

	// Per-invocation dial (address + protocol), filled by the dialog.
	dialPhase int
	addrSel   selectState
	protoSel  selectState
	connect   string // "ip"/"domain"/""
	pin       string // protocol pin; "" = auto (full failover)

	// Embedded shell: buffered pipe into client.Shell's stdin.
	stdinCh     chan []byte
	shellActive bool
	shellConn   bool // true once the goroutine has entered client.Shell
	shellErr    string
}

func (s *sessionViewState) transcript() []byte {
	if s.rec == nil {
		return s.replay
	}
	return s.rec.Bytes()
}

func (s *sessionViewState) view() string {
	switch {
	case s.mode == svShell && s.dialPhase == dialAddr:
		return s.addrSel.view()
	case s.mode == svShell && s.dialPhase == dialProto:
		return titleStyle.Render("session — new shell") + "\n\n" +
			dimStyle.Render("address: "+s.connect) + "\n\n" +
			s.protoSel.view()
	case s.mode == svRun && s.dialPhase == dialAddr:
		return s.addrSel.view()
	case s.mode == svRun && s.dialPhase == dialProto:
		return titleStyle.Render("session — new run") + "\n\n" +
			dimStyle.Render("address: "+s.connect) + "\n\n" +
			s.protoSel.view()
	case s.mode == svShell:
		// Dial done. Show connecting state until the goroutine is live,
		// then the transcript (or a cursor prompt when still empty).
		if !s.shellConn {
			out := titleStyle.Render("session — shell") + "\n\n"
			out += dimStyle.Render("address: "+orDash(s.connect)+"  connecting…") + "\n"
			return out
		}
		text := string(s.transcript())
		if text == "" {
			// No output yet — show a prompt cursor so the pane isn't blank.
			return dimStyle.Render("connected. type a command…") + "\n" + cursorStyle.Render("█")
		}
		if s.shellErr != "" {
			return text + "\n\n" + errStyle.Render(s.shellErr)
		}
		return text
	case s.mode == svRun:
		if s.cmd == "" {
			out := titleStyle.Render("session — run") + "\n\n"
			meta := "address: " + orDash(s.connect) + "  protocol: "
			if s.pin == "" {
				meta += "auto"
			} else {
				meta += s.pin
			}
			out += dimStyle.Render(meta) + "\n\n"
			out += "command: " + s.cmdInput + "█\n"
			out += "\n" + hintJoin(hint("Enter", "run"), hint("Esc", "back"))
			return out
		}
		out := titleStyle.Render("session — run") + "\n\n"
		out += dimStyle.Render("$ "+s.cmd) + "\n"
		out += string(s.transcript())
		if s.done {
			out += fmt.Sprintf("\n[exit %d]", s.exitCode)
		}
		return out
	default: // svReplay
		out := titleStyle.Render("session — replay") + "\n\n"
		out += dimStyle.Render(s.name) + "\n\n"
		out += string(s.replay)
		return out
	}
}

// shellOutputMsg: remote stdout arrived — re-render the transcript.
type shellOutputMsg struct{}
type shellConnMsg struct{}

// startShell launches the embedded shell: a pipe feeds keystrokes into
// client.Shell; remote stdout (OSC52-filtered) lands in the transcript and
// triggers a re-render via the waiting channel. No tea.Exec — the pane
// stays under bubbletea.
func (s *sessionViewState) startShell(m *Model) tea.Cmd {
	if m.store == nil {
		return nil
	}
	p, ok := m.selectedProfile()
	if !ok {
		return nil
	}
	p.Connect = s.connect
	verifier := auth.KDF(m.pass, p.Salt)
	rec := s.rec
	pin := s.pin
	ch := m.waiting
	cols, rows := m.shellSize()

	// Buffered channel instead of io.Pipe — keystrokes queue without
	// blocking the UI, and order is preserved.
	stdinCh := make(chan []byte, 64)
	s.stdinCh = stdinCh
	s.shellActive = true
	s.shellConn = false
	s.shellErr = ""

	// Adapt the channel to io.Reader for client.SetShellStdin.
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		for b := range stdinCh {
			if _, err := pw.Write(b); err != nil {
				return
			}
		}
	}()

	return func() tea.Msg {
		restoreOut := client.SetShellOutput(writerFunc(func(b []byte) (int, error) {
			n, err := rec.Write(b)
			select {
			case ch <- shellOutputMsg{}:
			default:
			}
			return n, err
		}))
		defer restoreOut()
		restoreIn := client.SetShellStdin(pr)
		defer restoreIn()
		client.SetShellSize(cols, rows)
		defer client.SetShellSize(0, 0)
		// Tell the TUI the goroutine is live and reading from the pipe.
		select {
		case ch <- shellConnMsg{}:
		default:
		}
		_, err := client.Shell(context.Background(), p, verifier, pin, nil)
		if err != nil {
			select {
			case ch <- errMsg{err}:
			default:
			}
			return nil
		}
		select {
		case ch <- shellDoneMsg{}:
		default:
		}
		return nil
	}
}

type shellDoneMsg struct{}

func (m *Model) updateSessionView(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case shellConnMsg:
		m.view.shellConn = true
		return m, nil
	case shellOutputMsg:
		return m, m.awaitMsg()
	case runOutputMsg:
		if m.view.rec != nil {
			_, _ = m.view.rec.Write(msg.data)
		}
		return m, m.awaitMsg()
	case runDoneMsg:
		m.view.exitCode = msg.code
		m.view.done = true
		m.recordSession("run")
		m.notice = fmt.Sprintf("run finished (exit %d)", msg.code)
		return m, nil
	case shellDoneMsg:
		m.closeStdin()
		m.view.shellActive = false
		m.recordSession("shell")
		m.notice = "shell closed"
		m.goHome()
		return m, nil
	case tea.KeyMsg:
		// Dial dialog: address then protocol, then launch.
		if m.view.dialPhase != dialNone {
			return m.updateDial(msg)
		}
		// Live shell: forward keystrokes into the buffered pipe (Ctrl+C is
		// handled by the global quit path before we get here).
		if m.view.mode == svShell && m.view.shellActive {
			if b := keyToBytes(msg); len(b) > 0 && m.view.stdinCh != nil {
				select {
				case m.view.stdinCh <- b:
				default: // buffer full — drop rather than freeze
				}
			}
			return m, nil
		}
		// Run-mode command entry: keystrokes accumulate in cmdInput only.
		if m.view.mode == svRun && m.view.cmd == "" {
			switch msg.Type {
			case tea.KeyEnter:
				m.view.cmd = m.view.cmdInput
				m.view.cmdInput = ""
				return m, tea.Batch(m.startRun(), m.awaitMsg())
			case tea.KeyBackspace:
				if n := len(m.view.cmdInput); n > 0 {
					m.view.cmdInput = m.view.cmdInput[:n-1]
				}
				return m, nil
			case tea.KeySpace:
				m.view.cmdInput += " "
				return m, nil
			}
			if msg.Type == tea.KeyRunes {
				m.view.cmdInput += string(msg.Runes)
			}
			return m, nil
		}
	}
	return m, nil
}

// updateDial drives the address + protocol select dialogs, then launches
// the shell or returns to run-command entry.
func (m *Model) updateDial(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch m.view.dialPhase {
	case dialAddr:
		if m.view.addrSel.move(msg) {
			return m, nil
		}
		if msg.Type == tea.KeyEnter {
			choice := m.view.addrSel.chosen()
			if choice == "ip" {
				m.view.connect = "ip"
			} else {
				m.view.connect = "domain"
			}
			m.view.dialPhase = dialProto
			m.view.protoSel = newSelect("protocol", protoOptions(m.view.mode == svShell)...)
			return m, nil
		}
		// Esc handled globally via pageBack/sessionBack.
	case dialProto:
		if m.view.protoSel.move(msg) {
			return m, nil
		}
		if msg.Type == tea.KeyEnter {
			choice := m.view.protoSel.chosen()
			if choice != "auto" {
				m.view.pin = choice
			}
			m.view.dialPhase = dialNone
			if m.view.mode == svShell {
				return m, m.view.startShell(m)
			}
			// Run: fall through to command entry.
			return m, nil
		}
	}
	return m, nil
}

// needsAddrChoice reports whether the profile has both a domain and a
// distinct IP — the only case the address dialog is useful.
func (m *Model) needsAddrChoice() bool {
	if m.store == nil {
		return false
	}
	p, ok := m.selectedProfile()
	if !ok {
		return false
	}
	return p.Host != "" && p.IP != "" && p.Host != p.IP
}

// beginSessionView opens a new shell or run and primes the dial dialog.
func (m *Model) beginSessionView(mode svMode) tea.Cmd {
	m.view = sessionViewState{mode: mode, rec: newTranscriptRecorder()}
	m.page = pageSessionView
	m.contentFocused = true
	if m.needsAddrChoice() {
		m.view.dialPhase = dialAddr
		m.view.addrSel = newSelect("address", "ip", "domain")
	} else {
		// Only one address: pre-fill connect and go straight to protocol.
		if p, ok := m.selectedProfile(); ok {
			if p.IP != "" && p.Host == p.IP {
				m.view.connect = "ip"
			} else if p.Host != "" {
				m.view.connect = "domain"
			} else if p.IP != "" {
				m.view.connect = "ip"
			}
		}
		m.view.dialPhase = dialProto
		m.view.protoSel = newSelect("protocol", protoOptions(mode == svShell)...)
	}
	return nil
}

// endSessionView returns to Home with the sidebar focused on the origin item.
func (m *Model) endSessionView() {
	m.closeStdin()
	m.view.shellActive = false
	m.goHome()
}

// closeStdin closes the stdin channel so the pipe adapter goroutine exits.
func (m *Model) closeStdin() {
	if m.view.stdinCh != nil {
		close(m.view.stdinCh)
		m.view.stdinCh = nil
	}
}

// sessionBack steps the session-view back one phase; false = nothing to
// step back to (caller exits the page).
func (m *Model) sessionBack() bool {
	switch m.view.dialPhase {
	case dialProto:
		if m.needsAddrChoice() {
			m.view.dialPhase = dialAddr
			return true
		}
		m.endSessionView()
		return true
	case dialAddr:
		m.endSessionView()
		return true
	}
	// Dial done: run cmd-entry exits; live shell owns esc via shellOwnsKeys.
	if m.view.mode == svRun && m.view.cmd == "" {
		m.endSessionView()
		return true
	}
	return false
}

type runDoneMsg struct{ code int }

func (m *Model) startRun() tea.Cmd {
	p, ok := m.selectedProfile()
	if !ok {
		return nil
	}
	p.Connect = m.view.connect
	verifier := auth.KDF(m.pass, p.Salt)
	cmd := m.view.cmd
	pin := m.view.pin
	ch := m.waiting
	return func() tea.Msg {
		w := writerFunc(func(b []byte) (int, error) {
			ch <- runOutputMsg{data: append([]byte(nil), b...)}
			return len(b), nil
		})
		code, err := client.Run(context.Background(), p, verifier, cmd, w, pin, nil)
		if err != nil {
			ch <- errMsg{err}
			return nil
		}
		ch <- runDoneMsg{code: code}
		return nil
	}
}

// recordSession persists the transcript as a vault SessionRec (spec §4.14:
// stdout only, already filtered on the way into rec).
func (m *Model) recordSession(kind string) {
	if m.store == nil || m.view.rec == nil {
		return
	}
	p, _ := m.selectedProfile()
	name := m.view.name
	if name == "" {
		name = strings.TrimSpace(m.view.cmd)
		if name == "" {
			name = kind
		}
	}
	rec := vault.SessionRec{
		ID: fmt.Sprintf("%d", time.Now().UnixNano()), ProfileID: p.ID,
		Kind: kind, Name: name,
		CreatedAt: nowUTC(), UpdatedAt: nowUTC(),
		Transcript: append([]byte(nil), m.view.rec.Bytes()...),
		ExitCode:   m.view.exitCode,
	}
	d := m.store.Data()
	d.Sessions = append(d.Sessions, rec)
	_ = m.store.Save()
}
