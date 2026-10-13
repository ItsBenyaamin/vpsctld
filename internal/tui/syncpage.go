package tui

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/client"
	"vpscontroller/internal/vault"
)

// syncState: serve (print code + LAN addrs, one joiner, mm:ss countdown) or
// join (addr → code → y/n diff confirm). Deviation from plan: the raw
// 32-hex code is rendered ungrouped on its own line (test regex).
type syncState struct {
	serving   bool
	code      string
	addrs     []string
	listener  net.Listener
	expiresAt time.Time

	joinAddr string
	joinCode string
	step     int // 0 idle, 1 addr entry, 2 code entry, 3 confirm
	input    textinput.Model
	pending  vault.Data
	diff     client.Diff
	err      string
}

func (s *syncState) stopServe() {
	if s.listener != nil {
		s.listener.Close()
		s.listener = nil
	}
	s.serving = false
}

func (s *syncState) view() string {
	if s.serving {
		// No pane padding — the bare code line must match ^[0-9a-f]{32}$.
		out := titleStyle.Render("sync") + "\n\n"
		out += "serving — one joiner, single-use\n"
		out += "code:\n"
		out += s.code + "\n"
		out += dimStyle.Render("connect from the other machine: vpsctl sync join <ip:port>") + "\n"
		for _, a := range s.addrs {
			out += "  " + a + "\n"
		}
		remain := time.Until(s.expiresAt)
		if remain < 0 {
			remain = 0
		}
		out += dimStyle.Render(fmt.Sprintf("expires in %02d:%02d", int(remain.Minutes()), int(remain.Seconds())%60)) + "\n"
		out += "\n" + hintJoin(hint("Esc", "back (stops serving)"))
		return out
	}
	out := titleStyle.Render("sync") + "\n\n"
	out += "  " + hint("s", "serve this vault") + "\n"
	out += "  " + hint("j", "join a remote vault") + "\n"
	switch s.step {
	case 1:
		out += "remote addr (ip:port): " + s.input.View() + "\n"
	case 2:
		out += "addr: " + s.joinAddr + "\n"
		out += "pairing code: " + s.input.View() + "\n"
	case 3:
		out += "addr: " + s.joinAddr + "\n"
		out += "diff:\n"
		for _, d := range s.diff.Details {
			out += "  " + d + "\n"
		}
		out += "merge? [y/N] " + s.input.View() + "\n"
	}
	if s.err != "" {
		out += errStyle.Render(s.err) + "\n"
	}
	return out
}

type syncTickMsg struct{}
type syncServeDoneMsg struct{ err error }
type syncJoinResultMsg struct {
	data vault.Data
	diff client.Diff
	err  error
}

func (m *Model) updateSync(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case syncTickMsg:
		if m.sync.serving && time.Now().Before(m.sync.expiresAt) {
			return m, tea.Tick(time.Second, func(time.Time) tea.Msg { return syncTickMsg{} })
		}
		if m.sync.serving {
			m.sync.stopServe()
			m.notice = "sync window expired"
		}
		return m, nil
	case syncServeDoneMsg:
		m.sync.stopServe()
		if msg.err != nil && !strings.Contains(msg.err.Error(), "use of closed") {
			m.notice = msg.err.Error()
		} else {
			m.notice = "sync complete"
		}
		return m, nil
	case syncJoinResultMsg:
		if msg.err != nil {
			m.sync.err = msg.err.Error()
			m.sync.step = 0
			return m, nil
		}
		m.sync.pending = msg.data
		m.sync.diff = msg.diff
		m.sync.step = 3
		m.sync.input = newInput("y/N", false)
		return m, nil
	case tea.KeyMsg:
		switch msg.Type {
		case tea.KeyEnter:
			return m.syncEnter()
		case tea.KeyRunes:
			if m.sync.step == 0 && !m.sync.serving {
				switch msg.Runes[0] {
				case 's':
					return m.startServe()
				case 'j':
					m.sync.step = 1
					m.sync.err = ""
					m.sync.input = newInput("ip:port", false)
					return m, nil
				}
			}
			var cmd tea.Cmd
			m.sync.input, cmd = m.sync.input.Update(msg)
			return m, cmd
		}
		if m.sync.step >= 1 {
			var cmd tea.Cmd
			m.sync.input, cmd = m.sync.input.Update(msg)
			return m, cmd
		}
	}
	return m, nil
}

func (m *Model) startServe() (tea.Model, tea.Cmd) {
	code, err := client.GenCode()
	if err != nil {
		m.notice = err.Error()
		return m, nil
	}
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		m.notice = err.Error()
		return m, nil
	}
	m.sync.serving = true
	m.sync.code = code
	m.sync.listener = l
	m.sync.expiresAt = time.Now().Add(5 * time.Minute)
	var addrs []string
	_, port, _ := net.SplitHostPort(l.Addr().String())
	for _, ip := range client.LanIPs() {
		addrs = append(addrs, net.JoinHostPort(ip, port))
	}
	if len(addrs) == 0 {
		addrs = append(addrs, l.Addr().String())
	}
	m.sync.addrs = addrs
	data := *m.store.Data()
	lsn := l
	ch := m.waiting
	return m, tea.Batch(
		tea.Tick(time.Second, func(time.Time) tea.Msg { return syncTickMsg{} }),
		func() tea.Msg {
			_, err := client.SyncServe(lsn, code, data, 5*time.Minute)
			ch <- syncServeDoneMsg{err: err}
			return nil
		},
		m.awaitMsg(),
	)
}

func (m *Model) syncEnter() (tea.Model, tea.Cmd) {
	val := strings.TrimSpace(m.sync.input.Value())
	m.sync.input.SetValue("")
	switch m.sync.step {
	case 1:
		if val == "" {
			return m, nil
		}
		m.sync.joinAddr = val
		m.sync.step = 2
		m.sync.input = newInput("code", false)
		return m, nil
	case 2:
		m.sync.joinCode = val
		addr := m.sync.joinAddr
		code := m.sync.joinCode
		local := m.store.Data()
		ch := m.waiting
		m.sync.err = ""
		return m, tea.Batch(func() tea.Msg {
			data, diff, err := client.SyncJoin(addr, code, local)
			ch <- syncJoinResultMsg{data: data, diff: diff, err: err}
			return nil
		}, m.awaitMsg())
	case 3:
		if strings.ToLower(val) != "y" {
			m.sync.err = "merge declined"
			m.sync.step = 0
			m.sync.joinAddr = ""
			return m, nil
		}
		merged := client.Merge(*m.store.Data(), m.sync.pending, time.Now())
		*m.store.Data() = merged
		if err := m.store.Save(); err != nil {
			m.sync.err = err.Error()
			return m, nil
		}
		m.notice = "vault merged"
		m.sync.step = 0
		m.sync.joinAddr = ""
		return m, nil
	}
	return m, nil
}
