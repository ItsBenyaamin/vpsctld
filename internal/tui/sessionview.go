package tui

import (
	"context"
	"fmt"
	"io"
	"os"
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

// sessionViewState: live shell (tea.Exec + client.Shell), run (streamed via
// waiting-channel msgs), or replay (stored transcript). stdin goes only to
// cmdInput — never the transcript recorder (spec §4.14).
type sessionViewState struct {
	mode     svMode
	rec      *transcriptRecorder
	cmdInput string
	replay   []byte
	name     string
	exitCode int
	done     bool
	cmd      string
}

func (s *sessionViewState) transcript() []byte {
	if s.rec == nil {
		return s.replay
	}
	return s.rec.Bytes()
}

func (s *sessionViewState) view() string {
	out := titleStyle.Render("session") + "\n\n"
	switch s.mode {
	case svShell:
		out += dimStyle.Render("live shell — ctrl+] detach, ctrl+c quit (confirm)") + "\n"
		out += string(s.transcript())
		if s.cmdInput != "" {
			out += "\n" + s.cmdInput
		}
	case svRun:
		if s.cmd == "" {
			out += "command: " + s.cmdInput + "█\n"
		} else {
			out += dimStyle.Render("$ " + s.cmd) + "\n"
			out += string(s.transcript())
			if s.done {
				out += fmt.Sprintf("\n[exit %d]", s.exitCode)
			}
		}
	case svReplay:
		out += dimStyle.Render("replay — " + s.name) + "\n"
		out += string(s.replay)
	}
	return paneStyle.Render(out)
}

// shellExec is the tea.ExecCommand for a live shell: bubbletea releases the
// terminal, we tee client.Shell's filtered stdout into the recorder, then
// the terminal is restored (plan T20 deviation: reuse client.Shell pumps).
type shellExec struct {
	inner func() error
}

func (c shellExec) Run() error               { return c.inner() }
func (c shellExec) SetStdin(io.Reader)       {}
func (c shellExec) SetStdout(io.Writer)      {}
func (c shellExec) SetStderr(io.Writer)      {}

func (s *sessionViewState) startShell(m *Model) tea.Cmd {
	if m.store == nil {
		return nil
	}
	p, ok := m.selectedProfile()
	if !ok {
		return nil
	}
	verifier := auth.KDF(m.pass, p.Salt)
	rec := s.rec
	return tea.Exec(shellExec{inner: func() error {
		restore := client.SetShellOutput(io.MultiWriter(os.Stdout, rec))
		defer restore()
		_, err := client.Shell(context.Background(), p, verifier, nil)
		return err
	}}, func(err error) tea.Msg {
		if err != nil {
			return errMsg{err}
		}
		return shellDoneMsg{}
	})
}

type shellDoneMsg struct{}

func (m *Model) updateSessionView(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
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
		m.recordSession("shell")
		m.notice = "shell closed"
		return m, nil
	case tea.KeyMsg:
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
			}
			if msg.Type == tea.KeyRunes {
				m.view.cmdInput += string(msg.Runes)
			}
			return m, nil
		}
	}
	return m, nil
}

type runDoneMsg struct{ code int }

func (m *Model) startRun() tea.Cmd {
	p, ok := m.selectedProfile()
	if !ok {
		return nil
	}
	verifier := auth.KDF(m.pass, p.Salt)
	cmd := m.view.cmd
	ch := m.waiting
	return func() tea.Msg {
		w := writerFunc(func(b []byte) (int, error) {
			ch <- runOutputMsg{data: append([]byte(nil), b...)}
			return len(b), nil
		})
		code, err := client.Run(context.Background(), p, verifier, cmd, w, "", nil)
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
