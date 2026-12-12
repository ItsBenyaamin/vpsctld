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

// syncState: linear Serve / Join flow like Vault — operation select, then
// stacked prompts. Esc steps back; two quick escs exit the page.
const (
	syncOp           = iota // Serve / Join select
	syncAddr                // join: remote addr
	syncCode                // join: pairing code
	syncConfirm             // join: y/n diff confirm
	syncServeConfirm        // serve: warning + y/N
	syncServing             // serve: code + addrs on screen
)

type syncState struct {
	step    int
	opSel   selectState
	input   textinput.Model
	op      string // "Serve" / "Join"
	addr    string
	code    string // join code entered
	pending vault.Data
	diff    client.Diff
	err     string

	// serve fields
	serveCode string
	addrs     []string
	listener  net.Listener
	expiresAt time.Time
}

func (s *syncState) stopServe() {
	if s.listener != nil {
		s.listener.Close()
		s.listener = nil
	}
}

func (s *syncState) view(m *model) string {
	switch s.step {
	case syncOp:
		return m.dialog(s.opSel.inner())
	case syncAddr:
		out := titleStyle.Render("sync — join") + "\n\n"
		out += "  " + dimStyle.Render("operation: Join") + "\n\n"
		out += "remote addr (ip:port):\n"
		out += "  " + s.input.View() + "\n"
		out += "\n" + hintJoin(hint("Enter", "next"), hint("Esc", "back"))
		return out
	case syncCode:
		out := titleStyle.Render("sync — join") + "\n\n"
		out += "  " + dimStyle.Render("operation: Join") + "\n"
		out += "  " + dimStyle.Render("addr: "+s.addr) + "\n\n"
		out += "pairing code:\n"
		out += "  " + s.input.View() + "\n"
		if s.err != "" {
			out += "\n" + errStyle.Render(s.err) + "\n"
		}
		out += "\n" + hintJoin(hint("Enter", "join"), hint("Esc", "back"))
		return out
	case syncServeConfirm:
		out := titleStyle.Render("sync — serve") + "\n\n"
		out += "This listens on all network interfaces for up to 5 minutes and\n"
		out += "offers your vault to anyone holding the one-time code.\n\n"
		out += "Unplug from untrusted networks first. Start serving? [y/N] " + s.input.View() + "\n"
		out += "\n" + hintJoin(hint("y", "serve"), hint("n/Esc", "cancel"))
		return out
	case syncConfirm:
		out := titleStyle.Render("sync — join") + "\n\n"
		out += "  " + dimStyle.Render("operation: Join") + "\n"
		out += "  " + dimStyle.Render("addr: "+s.addr) + "\n\n"
		out += "diff:\n"
		var b strings.Builder
		for _, d := range s.diff.Details {
			b.WriteString("  " + d + "\n")
		}
		out += b.String()
		out += "\nmerge? [y/N] " + s.input.View() + "\n"
		out += "\n" + hintJoin(hint("y", "merge"), hint("n/Esc", "cancel"))
		return out
	default: // syncServing
		// No pane padding — the bare code line must match ^[0-9a-f]{32}$.
		out := titleStyle.Render("sync — serve") + "\n\n"
		out += "serving — one joiner, single-use\n"
		out += "code:\n"
		out += s.serveCode + "\n"
		out += dimStyle.Render("connect from the other machine: vpsctl sync join <ip:port>") + "\n"
		var b strings.Builder
		for _, a := range s.addrs {
			b.WriteString("  " + a + "\n")
		}
		out += b.String()
		remain := time.Until(s.expiresAt)
		if remain < 0 {
			remain = 0
		}
		out += dimStyle.Render(fmt.Sprintf("expires in %02d:%02d", int(remain.Minutes()), int(remain.Seconds())%60)) + "\n"
		out += "\n" + hintJoin(hint("Esc", "back (stops serving)"))
		return out
	}
}

type syncTickMsg struct{}
type syncServeDoneMsg struct{ err error }
type syncJoinResultMsg struct {
	data vault.Data
	diff client.Diff
	err  error
}

// beginSync resets the wizard to the operation select.
func (m *model) beginSync() {
	m.sync = syncState{
		step:  syncOp,
		opSel: newSelect("operation", "Serve", "Join"),
	}
}

func (m *model) updateSync(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case syncTickMsg:
		if m.sync.step != syncServing {
			return m, nil
		}
		if time.Now().Before(m.sync.expiresAt) {
			return m, tea.Tick(time.Second, func(time.Time) tea.Msg { return syncTickMsg{} })
		}
		m.sync.stopServe()
		m.sync.step = syncOp
		m.notice = "sync window expired"
		return m, nil
	case syncServeDoneMsg:
		m.sync.stopServe()
		m.sync.step = syncOp
		if msg.err != nil && !strings.Contains(msg.err.Error(), "use of closed") {
			m.pageErr = msg.err.Error()
		} else {
			m.notice = "sync complete"
		}
		return m, nil
	case syncJoinResultMsg:
		if msg.err != nil {
			m.sync.err = msg.err.Error()
			m.sync.step = syncCode
			m.sync.input = newInput("code", false)
			m.sync.input.SetValue(m.sync.code)
			return m, nil
		}
		m.sync.pending = msg.data
		m.sync.diff = msg.diff
		m.sync.step = syncConfirm
		m.sync.input = newInput("y/N", false)
		return m, nil
	case tea.KeyMsg:
		switch m.sync.step {
		case syncOp:
			if m.sync.opSel.move(msg) {
				return m, nil
			}
			if msg.Type == tea.KeyEnter {
				m.sync.op = m.sync.opSel.chosen()
				m.sync.err = ""
				if m.sync.op == "Serve" {
					m.sync.step = syncServeConfirm
					m.sync.input = newInput("y/N", false)
					return m, nil
				}
				m.sync.step = syncAddr
				m.sync.input = newInput("ip:port", false)
				return m, nil
			}
			// Esc handled globally via syncBack.
			return m, nil
		case syncServeConfirm:
			if msg.Type == tea.KeyRunes && len(msg.Runes) == 1 {
				switch msg.Runes[0] {
				case 'y':
					return m.startServe()
				case 'n':
					m.sync.step = syncOp
					return m, nil
				}
			}
			return m, nil
		case syncConfirm:
			if msg.Type == tea.KeyEnter {
				return m.syncEnter()
			}
			// y/n single-key merge.
			if msg.Type == tea.KeyRunes && len(msg.Runes) == 1 {
				switch msg.Runes[0] {
				case 'y':
					merged := client.Merge(*m.store.Data(), m.sync.pending, time.Now())
					*m.store.Data() = merged
					if err := m.store.Save(); err != nil {
						m.sync.err = err.Error()
						return m, nil
					}
					m.notice = "vault merged"
					m.sync.step = syncOp
					return m, nil
				case 'n':
					m.sync.err = "merge declined"
					m.sync.step = syncOp
					return m, nil
				}
			}
			return m, nil
		default: // syncAddr / syncCode text steps
			switch msg.Type {
			case tea.KeyEnter:
				return m.syncEnter()
			}
			var cmd tea.Cmd
			m.sync.input, cmd = m.sync.input.Update(msg)
			return m, cmd
		}
	}
	return m, nil
}

// syncBack steps back one; false = at operation select (exit).
func (m *model) syncBack() bool {
	switch m.sync.step {
	case syncServing:
		m.sync.stopServe()
		m.sync.step = syncOp
		return true
	case syncAddr:
		m.sync.step = syncOp
		return true
	case syncCode:
		m.sync.step = syncAddr
		m.sync.input = newInput("ip:port", false)
		m.sync.input.SetValue(m.sync.addr)
		return true
	case syncServeConfirm:
		m.sync.step = syncOp
		return true
	case syncConfirm:
		m.sync.step = syncCode
		m.sync.input = newInput("code", false)
		m.sync.input.SetValue(m.sync.code)
		return true
	}
	return false
}

func (m *model) startServe() (tea.Model, tea.Cmd) {
	code, err := client.GenCode()
	if err != nil {
		m.pageErr = err.Error()
		return m, nil
	}
	// Bind to a specific LAN address, never all interfaces (audit L-2): a
	// catch-all listener exposes the pairing endpoint on every network the
	// machine has, including ones the printed addresses never mention. The
	// bound address is the only printed address; loopback is the last
	// resort (same-machine pairing) if the LAN IP cannot be bound.
	bindIP := ""
	for _, ip := range client.LanIPs() {
		bindIP = ip
		break
	}
	if bindIP == "" {
		bindIP = "127.0.0.1"
	}
	l, err := net.Listen("tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil && bindIP != "127.0.0.1" {
		bindIP = "127.0.0.1"
		l, err = net.Listen("tcp", net.JoinHostPort(bindIP, "0"))
	}
	if err != nil {
		m.pageErr = err.Error()
		return m, nil
	}
	m.sync.step = syncServing
	m.sync.serveCode = code
	m.sync.listener = l
	m.sync.expiresAt = time.Now().Add(5 * time.Minute)
	m.sync.addrs = []string{l.Addr().String()}
	data := m.store.Data().Clone()
	lsn := l
	ch := m.waiting
	return m, tea.Batch(
		tea.Tick(time.Second, func(time.Time) tea.Msg { return syncTickMsg{} }),
		func() tea.Msg {
			_, err := client.SyncServe(lsn, code, data, 5*time.Minute)
			sendWaitTerminal(ch, syncServeDoneMsg{err: err})
			return nil
		},
		m.awaitMsg(),
	)
}

func (m *model) syncEnter() (tea.Model, tea.Cmd) {
	val := strings.TrimSpace(m.sync.input.Value())
	m.sync.input.SetValue("")
	switch m.sync.step {
	case syncAddr:
		if val == "" {
			return m, nil
		}
		m.sync.addr = val
		m.sync.step = syncCode
		m.sync.input = newInput("code", false)
		return m, nil
	case syncCode:
		m.sync.code = val
		addr := m.sync.addr
		local := m.store.Data().Clone()
		ch := m.waiting
		m.sync.err = ""
		return m, tea.Batch(func() tea.Msg {
			data, diff, err := client.SyncJoin(addr, val, &local)
			sendWaitTerminal(ch, syncJoinResultMsg{data: data, diff: diff, err: err})
			return nil
		}, m.awaitMsg())
	case syncConfirm:
		if strings.ToLower(val) != "y" {
			m.sync.err = "merge declined"
			m.sync.step = syncOp
			return m, nil
		}
		merged := client.Merge(*m.store.Data(), m.sync.pending, time.Now())
		*m.store.Data() = merged
		if err := m.store.Save(); err != nil {
			m.sync.err = err.Error()
			return m, nil
		}
		m.notice = "vault merged"
		m.sync.step = syncOp
		return m, nil
	}
	return m, nil
}
