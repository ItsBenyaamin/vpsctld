package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/term"

	"vpscontroller/internal/client"
	"vpscontroller/internal/shellpalette"
	"vpscontroller/internal/vault"
)

type svMode int

const (
	svShell svMode = iota
	svRun
)

// Dial-dialog phases (shared by shell and run).
const (
	dialNone  = iota // not in dial (after dial completes)
	dialAddr         // address: auto / ip / domain
	dialProto        // protocol: auto first, then transports
)

// Connection states for the local REPL.
const (
	connIdle = iota
	connConnecting
	connConnected
	connDisconnected
	connFailed
)

// cmdEntry: one `$ cmd` block — output below the command, the transport
// error below that, `[exit N]` only when the command failed.
type cmdEntry struct {
	cmd  string
	sink *outputSink
	err  string
	code int
	done bool
}

// sessionViewState: a local REPL, not a PTY — commands are typed into a
// textinput and each runs through client.Run (bash -c; the server merges
// stderr into stdout frames, so command errors appear in the output).
// Connection state is probe-based: after dial we run a cheap `true` probe
// (real connection logs), and a disconnected shell reconnects on the next
// command. The input line is stdin and never reaches an output sink.
// Output is shown live only and never stored.
type sessionViewState struct {
	mode svMode
	name string

	// Per-invocation dial (address + protocol), filled by the dialog.
	dialPhase int
	addrSel   selectState
	protoSel  selectState
	connect   string // "ip"/"domain"/""
	pin       string // protocol pin; "" = auto (full failover)

	// epoch is the session generation: async messages queued for a
	// previous session (the waiting channel outlives pages) are ignored.
	epoch      int
	connState  int
	connLogs   []string
	connErr    string
	ctx        context.Context
	cancel     context.CancelFunc
	entries    []cmdEntry
	input      textinput.Model
	busy       bool
	pendingCmd string // run: command queued until the dial dialog finishes

	// Ctrl+P command picker (run mode; nil = closed).
	palette *runPaletteState

	// Disconnect confirm (ctrl+c inside a session).
	disconnectModal bool
	disconnectSel   selectState

	// startedAt stamps this session's begin (display only: header
	// elapsed + home activity duration). Zero in hand-built states.
	startedAt time.Time
}

// sendWaitTerminal posts a TERMINAL message (connect/entry/handover done)
// to the async funnel. Terminal messages must never be dropped: dropping
// one leaves the page stuck in its busy/connecting state forever (the old
// trySendWait silently discarded them when the 16-slot funnel was full).
// The sender is always a tea.Cmd goroutine, so parking here is safe and
// bounded: the tea loop is armed via awaitMsg and drains the funnel —
// during a shell handover the message is what triggers RestoreTerminal,
// so the loop resumes precisely by consuming it. There is no page-alive
// context to select on at these sites: the handover site has already
// cancelled the view ctx (beginHandover), and selecting on the
// connect/run ctx would drop the verdict exactly on disconnect, where
// the handler distinguishes context.Canceled from a real failure.
// Non-terminal traffic (conn logs, run output, transfer progress) keeps
// the non-blocking drop pattern at its call sites.
func sendWaitTerminal(ch chan tea.Msg, msg tea.Msg) {
	ch <- msg
}

// Async messages: everything funnels through m.waiting and carries the
// session epoch so a previous session's stragglers are ignored.
type connLogMsg struct {
	epoch int
	text  string
}

type connectDoneMsg struct {
	epoch int
	err   error
}

// runOutputMsg carries remote stdout bytes into an entry sink.
type runOutputMsg struct {
	epoch int
	idx   int
	data  []byte
}

type entryDoneMsg struct {
	epoch int
	idx   int
	code  int
	err   error
}

// handoverDoneMsg: client.Shell returned after a terminal handover. The
// captured output arrives as a plain byte slice — buf was local to the shell
// goroutine, so the tea loop can append it to the sink race-free.
type handoverDoneMsg struct {
	epoch  int
	idx    int
	code   int
	err    error
	output []byte
}

func (s *sessionViewState) modeLabel() string {
	if s.mode == svShell {
		return "shell"
	}
	return "run"
}

// header is the fixed top block inside the session panel: title, a
// profile · transport · state meta line, and the hint row. Ctrl+] is
// the only key the TUI can act on while the terminal is handed over —
// it must be visible.
func (s *sessionViewState) header(m *model) string {
	profile, transport := "-", s.transportLabel(m)
	if p, ok := m.selectedProfile(); ok {
		profile = p.Name
	}
	state := "idle"
	switch s.connState {
	case connConnecting:
		state = "connecting…"
	case connConnected:
		state = "connected"
	case connDisconnected:
		state = "disconnected"
	case connFailed:
		state = "failed"
	}
	elapsed := ""
	if !s.startedAt.IsZero() && s.connState == connConnected {
		elapsed = " · " + time.Since(s.startedAt).Round(time.Second).String()
	}
	// The panel title already says "session — <mode>"; don't repeat it.
	return dimStyle.Render(profile+" · "+transport+" · "+state+elapsed) + "\n" +
		hintJoin(hint("Esc", "back"), hint("Ctrl+]", "detach"))
}

// transportLabel is the effective protocol for this session: the dial
// pin, else the profile mandate, else the auto ladder.
func (s *sessionViewState) transportLabel(m *model) string {
	if s.pin != "" {
		return s.pin
	}
	if p, ok := m.selectedProfile(); ok && p.PinnedProto() != "" {
		return p.PinnedProto()
	}
	return "auto"
}

// wrapErr breaks an error into lines of at most width cells. A failed walk
// now reports EVERY attempt ("ws://host:80: 502; wss://host:443: 404; …"),
// which is several KB on one logical line — unwrapped it floods the pane
// (and splitTail, which counts \n only, would keep the whole blob). Breaks
// at spaces when it can; over-long tokens (URLs, addresses) are hard-split.
func wrapErr(text string, width int) string {
	if width < 8 {
		return text
	}
	var b strings.Builder
	for i, line := range strings.Split(text, "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		col := 0
		for _, word := range strings.Split(line, " ") {
			w := []rune(word)
			for len(w) > width { // one token wider than the pane
				if col > 0 {
					b.WriteByte('\n')
					col = 0
				}
				b.WriteString(string(w[:width]))
				b.WriteByte('\n')
				w = w[width:]
			}
			word = string(w)
			if col > 0 && col+1+len(w) > width {
				b.WriteByte('\n')
				col = 0
			}
			if col > 0 {
				b.WriteByte(' ')
				col++
			}
			b.WriteString(word)
			col += len(w)
		}
	}
	return b.String()
}

func (s *sessionViewState) view(m *model) string {
	if s.disconnectModal {
		return m.dialog(s.disconnectSel.inner())
	}
	if s.palette != nil {
		return s.palette.view(m)
	}
	switch s.dialPhase {
	case dialAddr:
		return m.dialog(s.addrSel.inner())
	case dialProto:
		return m.dialog(titleStyle.Render("session — "+s.modeLabel()) + "\n\n" +
			dimStyle.Render("address: "+orDash(s.connect)) + "\n\n" +
			s.protoSel.inner())
	}
	cols, rows := m.paneSize()
	// Body only — the header (title + hints) sits outside the tail-fit so
	// it is never scrolled away.
	var b strings.Builder
	switch s.connState {
	case connIdle:
		if s.mode == svShell {
			b.WriteString(dimStyle.Render("Enter: open a shell") + "\n\n")
		} else {
			b.WriteString(dimStyle.Render("type a command — Enter connects and runs") + "\n\n")
		}
	case connConnecting:
		b.WriteString(dimStyle.Render("address: "+orDash(s.connect)+"  connecting…") + "\n")
		for _, l := range s.connLogs {
			b.WriteString(dimStyle.Render(wrapErr(l, cols)) + "\n")
		}
	case connConnected:
		if len(s.entries) == 0 {
			b.WriteString(dimStyle.Render("Connected, type a command") + "\n\n")
		}
	case connDisconnected:
		b.WriteString(dimStyle.Render("disconnected.") + "\n")
		if s.mode == svShell {
			b.WriteString(dimStyle.Render("Enter: new shell") + "\n\n")
		}
	case connFailed:
		// Every dial action/result stays visible, one per line.
		for _, l := range s.connLogs {
			b.WriteString(dimStyle.Render(wrapErr(l, cols)) + "\n")
		}
		b.WriteString(errStyle.Render(wrapErr(s.connErr, cols)) + "\n\n")
		if s.mode == svShell {
			b.WriteString(dimStyle.Render("Enter: retry") + "\n\n")
		}
	}
	for i := range s.entries {
		e := &s.entries[i]
		b.WriteString("$ " + e.cmd + "\n")
		if out := e.sink.Bytes(); len(out) > 0 {
			b.Write(out)
			if out[len(out)-1] != '\n' {
				b.WriteByte('\n')
			}
		}
		if e.done && e.code != 0 {
			fmt.Fprintf(&b, "[exit %d]\n", e.code)
		}
		if e.err != "" {
			b.WriteString(errStyle.Render(wrapErr(e.err, cols)) + "\n")
		}
	}
	// Run mode has a REPL input line; shell mode never shows one — the
	// real terminal is the input (handover), not a textinput. The input
	// is pinned to the panel bottom; the body above it is tail-fitted.
	header := s.header(m)
	inputLine := ""
	if s.mode != svShell && s.connState != connConnecting {
		inputLine = s.input.View()
	}
	if m.width < 1 && m.height < 1 {
		body := splitTail(b.String(), rows-3)
		if inputLine != "" {
			body += inputLine
		}
		return header + "\n\n" + body
	}
	innerH := rows - 2
	headerLines := strings.Count(header, "\n") + 1
	bodyLines := b.String()
	avail := innerH - headerLines - 1 // separator line below the header
	if inputLine != "" {
		avail-- // input slot pinned at the panel bottom
	}
	if avail < 0 {
		avail = 0
	}
	bodyLines = splitTail(bodyLines, avail)
	bodyLines = strings.TrimSuffix(bodyLines, "\n")
	used := headerLines + 1
	if bodyLines != "" {
		used += strings.Count(bodyLines, "\n") + 1
	}
	if inputLine != "" {
		used++
	}
	// used counts the separator line; the emitted text has one fewer
	// (header and body join directly), so filler needs +1 to land the
	// input exactly on the panel's last inner line.
	filler := innerH - used + 1
	if filler < 0 {
		filler = 0
	}
	full := header + "\n"
	if bodyLines != "" {
		full += bodyLines + "\n"
	}
	full += strings.Repeat("\n", filler)
	if inputLine != "" {
		full += inputLine
	}
	return panel("session — "+s.modeLabel(), full, cols, rows)
}

func (m *model) updateSessionView(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case connLogMsg:
		if msg.epoch != m.view.epoch {
			return m, m.awaitMsg()
		}
		m.view.connLogs = append(m.view.connLogs, msg.text)
		return m, m.awaitMsg()
	case connectDoneMsg:
		if msg.epoch != m.view.epoch {
			return m, m.awaitMsg()
		}
		if msg.err != nil {
			if m.view.pendingCmd != "" {
				m.view.input.SetValue(m.view.pendingCmd)
				m.view.pendingCmd = ""
			}
			if errors.Is(msg.err, context.Canceled) {
				m.view.connState = connDisconnected
				m.view.connLogs = nil
			} else {
				m.view.connState = connFailed
				m.view.connErr = msg.err.Error()
			}
			return m, nil
		}
		m.view.connState = connConnected
		m.view.connLogs = nil
		m.view.connErr = ""
		if m.view.mode == svShell {
			// Probe succeeded — hand the terminal over to the shell.
			return m.beginHandover()
		}
		if m.view.pendingCmd != "" {
			cmd := m.view.pendingCmd
			m.view.pendingCmd = ""
			idx := m.appendEntry(cmd)
			return m, tea.Batch(m.runEntry(idx), m.awaitMsg())
		}
		return m, nil
	case runOutputMsg:
		if msg.epoch != m.view.epoch {
			return m, m.awaitMsg()
		}
		if msg.idx >= 0 && msg.idx < len(m.view.entries) {
			_, _ = m.view.entries[msg.idx].sink.Write(msg.data)
		}
		return m, m.awaitMsg()
	case entryDoneMsg:
		if msg.epoch != m.view.epoch {
			return m, m.awaitMsg()
		}
		if msg.idx < 0 || msg.idx >= len(m.view.entries) {
			return m, nil
		}
		e := &m.view.entries[msg.idx]
		e.done = true
		e.code = msg.code
		m.view.busy = false
		if msg.err != nil {
			if errors.Is(msg.err, context.Canceled) {
				// Disconnect pressed mid-run — not a command exit.
				e.code = 0
				m.view.connState = connDisconnected
				m.view.connLogs = nil
			} else {
				e.err = msg.err.Error()
				m.view.connState = connDisconnected
			}
			return m, nil
		}
		// Success — connected (run reconnects implicitly per command).
		m.view.connState = connConnected
		m.view.connLogs = nil
		m.recordActivity(int64(len(e.sink.Bytes())))
		return m, nil
	case handoverDoneMsg:
		if msg.epoch != m.view.epoch {
			return m, m.awaitMsg()
		}
		if m.prog != nil {
			if err := m.prog.RestoreTerminal(); err != nil {
				// A failed restore leaves the renderer down — retry once,
				// then surface it instead of showing a dead screen.
				if err2 := m.prog.RestoreTerminal(); err2 != nil {
					m.pageErr = "terminal restore failed: " + err2.Error()
				}
			}
		}
		if msg.idx >= 0 && msg.idx < len(m.view.entries) {
			e := &m.view.entries[msg.idx]
			if len(msg.output) > 0 {
				_, _ = e.sink.Write(msg.output)
			}
			e.done = true
			e.code = msg.code
			if msg.err != nil && !errors.Is(msg.err, context.Canceled) {
				e.err = msg.err.Error()
			}
		}
		m.view.busy = false
		m.view.connState = connDisconnected
		m.view.connLogs = nil
		m.view.connErr = ""
		m.recordActivity(int64(len(msg.output)))
		// The raw shell wrote to the real terminal; wipe its output and
		// re-sync the size so no stale frame survives the restore.
		return m, m.redrawCmd()
	case tea.KeyMsg:
		if m.view.disconnectModal {
			return m.updateDisconnect(msg)
		}
		if m.view.palette != nil {
			return m.updateRunPalette(msg)
		}
		if msg.Type == tea.KeyCtrlP && m.view.mode == svRun {
			m.openRunPalette()
			return m, nil
		}
		if m.view.dialPhase != dialNone {
			return m.updateDial(msg)
		}
		// Shell mode has no REPL: every Enter opens a new SSH-parity
		// handover (raw terminal on the real stdin/stdout); all other keys
		// are ignored here — during handover the tea loop isn't even
		// running, so ctrl+c is pure passthrough.
		if m.view.mode == svShell {
			if msg.Type == tea.KeyEnter && !m.view.busy && m.view.connState != connConnecting {
				if m.view.connect == "" {
					m.primeDial()
					return m, nil
				}
				// Probe first so the connection log (dialing…, failover
				// notices — one per line) shows like New Run does; the
				// handover starts when the probe succeeds.
				return m, tea.Batch(m.startConnect(), m.awaitMsg())
			}
			return m, nil
		}
		if msg.Type == tea.KeyEnter {
			return m.submitREPL()
		}
		// Bubbletea reports a lone space as KeySpace with Runes set;
		// normalize hand-built messages too.
		if msg.Type == tea.KeySpace && len(msg.Runes) == 0 {
			msg.Runes = []rune{' '}
		}
		var cmd tea.Cmd
		m.view.input, cmd = m.view.input.Update(msg)
		return m, cmd
	}
	return m, nil
}

// recordActivity notes a completed command/handover for the home
// dashboard (display only): transport in effect, output bytes, and the
// session duration so far.
func (m *model) recordActivity(outBytes int64) {
	m.lastMode = m.view.modeLabel()
	m.lastTransport = m.view.transportLabel(m)
	m.lastBytes = outBytes
	if !m.view.startedAt.IsZero() {
		m.lastDuration = time.Since(m.view.startedAt)
	}
	m.activityBytes = append(m.activityBytes, outBytes)
}

// submitREPL runs the typed command. A disconnected shell probes first
// (connect logs, then the command); run mode connects implicitly through
// client.Run.
func (m *model) submitREPL() (tea.Model, tea.Cmd) {
	cmd := strings.TrimSpace(m.view.input.Value())
	if cmd == "" {
		return m, nil
	}
	return m.launchCommand(cmd, true)
}

// launchCommand executes one run command (typed or from Ctrl+P). clearInput
// is false for the palette: the REPL line is untouched.
func (m *model) launchCommand(cmd string, clearInput bool) (tea.Model, tea.Cmd) {
	if m.view.busy || m.view.connState == connConnecting {
		return m, nil
	}
	if _, ok := m.selectedProfile(); !ok {
		m.pageErr = "no profile — enroll one first"
		return m, nil
	}
	if clearInput {
		m.view.input.SetValue("")
	}
	// A dial dialog is already up: queue the command and let that flow
	// connect and run it.
	if m.view.dialPhase != dialNone {
		m.view.pendingCmd = cmd
		return m, nil
	}
	// A fresh run session primes no dial dialogs — the first command
	// opens them, then connects and runs.
	if m.view.connect == "" && m.view.connState == connIdle {
		m.view.pendingCmd = cmd
		m.primeDial()
		return m, nil
	}
	idx := m.appendEntry(cmd)
	return m, tea.Batch(m.runEntry(idx), m.awaitMsg())
}

// appendEntry adds a `$ cmd` block with a fresh output sink and marks
// the REPL busy until entryDoneMsg lands.
func (m *model) appendEntry(cmd string) int {
	m.view.entries = append(m.view.entries, cmdEntry{cmd: cmd, sink: newOutputSink()})
	m.view.busy = true
	return len(m.view.entries) - 1
}

// startConnect probes the connection: client.Run("true") with the real
// failover notices streamed into connLogs (bash builtin — one dial, no
// side effects). Success clears the logs and shows "Connected".
func (m *model) startConnect() tea.Cmd {
	p, ok := m.selectedProfile()
	if !ok {
		return nil
	}
	p.Connect = m.view.connect
	verifier := verifierFor(p)
	pin := m.view.pin
	// An explicit dialog choice is the per-invocation override: mark it
	// DialProto so it beats the enroll-mandated p.Protocol and counts as
	// CLI-sourced in dialPairs. With no choice (pin==""), PinnedProto()
	// falls back to p.Protocol inside the client.
	if pin != "" {
		p.DialProto = pin
	}
	if m.view.cancel != nil {
		m.view.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.view.ctx, m.view.cancel = ctx, cancel
	m.view.connState = connConnecting
	m.view.connErr = ""
	m.view.connLogs = []string{"dialing " + dialTarget(p, m.view.connect) + "…"}
	epoch := m.view.epoch
	ch := m.waiting
	return func() tea.Msg {
		notice := func(proto string, cause error, next string) {
			select {
			case ch <- connLogMsg{epoch: epoch, text: client.NoticeMessage(proto, cause, next)}:
			default: // channel full — drop the notice, never block the dial
			}
		}
		_, err := client.Run(ctx, client.RunOptions{
			Profile:  p,
			Verifier: verifier,
			Cmd:      "true",
			Stdout:   io.Discard,
			Pinned:   pin,
			Notice:   notice,
		})
		sendWaitTerminal(ch, connectDoneMsg{epoch: epoch, err: err})
		return nil
	}
}

// dialTarget is the address shown in the connecting log line: the effective
// target, which is the stored dial pin when one is set (the dial plan uses
// the pin ahead of Host/IP, so showing Host here would be misleading).
func dialTarget(p vault.Profile, connect string) string {
	if pin := p.DialPin(); pin != "" {
		return pin
	}
	if connect == "domain" && p.Host != "" {
		return p.Host
	}
	if p.IP != "" {
		return p.IP
	}
	return p.Host
}

// runEntry executes the entry's command through client.Run; stdout lands
// in the entry sink via runOutputMsg (never directly — the tea loop
// owns the sink).
func (m *model) runEntry(idx int) tea.Cmd {
	p, ok := m.selectedProfile()
	if !ok {
		return nil
	}
	p.Connect = m.view.connect
	verifier := verifierFor(p)
	cmd := m.view.entries[idx].cmd
	pin := m.view.pin
	// An explicit dialog choice is the per-invocation override: mark it
	// DialProto so it beats the enroll-mandated p.Protocol and counts as
	// CLI-sourced in dialPairs. With no choice (pin==""), PinnedProto()
	// falls back to p.Protocol inside the client.
	if pin != "" {
		p.DialProto = pin
	}
	epoch := m.view.epoch
	ctx := m.view.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ch := m.waiting
	return func() tea.Msg {
		w := writerFunc(func(b []byte) (int, error) {
			// Non-blocking: a full funnel drops output rather than
			// parking the run goroutine in the writer — and a cancelled
			// ctx drops it too, so a disconnect cannot wedge here either.
			select {
			case ch <- runOutputMsg{epoch: epoch, idx: idx, data: append([]byte(nil), b...)}:
			case <-ctx.Done():
			default:
			}
			return len(b), nil
		})
		code, err := client.Run(ctx, client.RunOptions{
			Profile:  p,
			Verifier: verifier,
			Cmd:      cmd,
			Stdout:   w,
			Pinned:   pin,
		})
		sendWaitTerminal(ch, entryDoneMsg{epoch: epoch, idx: idx, code: code, err: err})
		return nil
	}
}

// redrawCmd forces a clean full frame at the terminal's actual size: the
// screen is cleared (no raw-shell output or stale frame survives) and the
// size is re-read in case it changed while the terminal was released.
func (m *model) redrawCmd() tea.Cmd {
	w, h := m.width, m.height
	if cw, ch, err := term.GetSize(int(os.Stdout.Fd())); err == nil && cw > 0 && ch > 0 {
		w, h = cw, ch
	}
	cmds := []tea.Cmd{tea.ClearScreen}
	if w > 0 && h > 0 {
		cmds = append(cmds, func() tea.Msg {
			return tea.WindowSizeMsg{Width: w, Height: h}
		})
	}
	return tea.Batch(cmds...)
}

// beginHandover hands the terminal to the SSH-parity shell loop
// (2026-10-18 shell handover): ReleaseTerminal restores the real
// terminal (cooked, no alt-screen), client.Shell runs raw-mode on the
// actual stdin/stdout with reconnect-inside, and handoverDoneMsg restores
// the TUI and files the captured output into the "(shell)" entry's sink
// for live display. The shell goroutine only touches its local buf —
// the tea loop owns the sink.
// Notice/OnReconnect stay silent: ssh prints nothing either, and notices
// would land on the user's real terminal mid-session.
func (m *model) beginHandover() (tea.Model, tea.Cmd) {
	if m.prog == nil {
		m.pageErr = "handover unavailable (no program)"
		return m, nil
	}
	p, ok := m.selectedProfile()
	if !ok {
		m.pageErr = "no profile — enroll one first"
		return m, nil
	}
	p.Connect = m.view.connect
	verifier := verifierFor(p)
	pin := m.view.pin
	// An explicit dialog choice is the per-invocation override: mark it
	// DialProto so it beats the enroll-mandated p.Protocol and counts as
	// CLI-sourced in dialPairs. With no choice (pin==""), PinnedProto()
	// falls back to p.Protocol inside the client.
	if pin != "" {
		p.DialProto = pin
	}
	epoch := m.view.epoch
	palette := &shellpalette.Config{}
	for _, c := range availableCommands(m.store.Data(), p.ID) {
		palette.Items = append(palette.Items, shellpalette.Item{
			Name: c.Name, Cmd: c.Cmd, Global: c.ProfileID == "",
		})
	}
	if m.view.cancel != nil {
		m.view.cancel()
		m.view.cancel = nil
		m.view.ctx = nil
	}
	ctx := m.view.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	idx := m.appendEntry("(shell)")
	m.view.connState = connConnecting
	m.view.connLogs = nil
	m.view.connErr = ""
	if err := m.prog.ReleaseTerminal(); err != nil {
		e := &m.view.entries[idx]
		e.done = true
		e.err = err.Error()
		m.view.busy = false
		m.view.connState = connFailed
		// Release may have already stopped the renderer — bring the
		// terminal back so the TUI keeps drawing.
		_ = m.prog.RestoreTerminal()
		return m, m.redrawCmd()
	}
	ch := m.waiting
	return m, tea.Batch(func() tea.Msg {
		var buf bytes.Buffer
		code, err := client.Shell(ctx, p, verifier, client.ShellHooks{
			Pinned: pin,
			Notice: func(string) {},
			Tee: writerFunc(func(b []byte) (int, error) {
				buf.Write(b)
				return len(b), nil
			}),
			Palette: palette,
		})
		sendWaitTerminal(ch, handoverDoneMsg{epoch: epoch, idx: idx, code: code, err: err, output: buf.Bytes()})
		return nil
	}, m.awaitMsg())
}

// updateDial drives the address + protocol select dialogs, then probes
// the connection (run) or starts the shell handover.
func (m *model) updateDial(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch m.view.dialPhase {
	case dialAddr:
		if m.view.addrSel.move(msg) {
			return m, nil
		}
		if msg.Type == tea.KeyEnter {
			choice := m.view.addrSel.chosen()
			if choice == "auto" {
				// Randomly pick ip or domain and skip the protocol
				// dialog — pin stays "" (full auto failover).
				if rand.Intn(2) == 0 {
					m.view.connect = "ip"
				} else {
					m.view.connect = "domain"
				}
				m.view.dialPhase = dialNone
				return m, tea.Batch(m.startConnect(), m.awaitMsg())
			}
			m.view.connect = choice
			m.view.dialPhase = dialProto
			m.view.protoSel = newSelect("protocol", protoOptions()...)
			return m, nil
		}
	case dialProto:
		if m.view.protoSel.move(msg) {
			return m, nil
		}
		if msg.Type == tea.KeyEnter {
			if choice := m.view.protoSel.chosen(); choice != "auto" {
				m.view.pin = choice
			}
			m.view.dialPhase = dialNone
			return m, tea.Batch(m.startConnect(), m.awaitMsg())
		}
	}
	return m, nil
}

// updateDisconnect: up/down/enter on the disconnect confirm (ctrl+c
// toggles it off in the global handler; Esc closes it via sessionBack).
func (m *model) updateDisconnect(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.view.disconnectSel.move(msg) {
		return m, nil
	}
	if msg.Type == tea.KeyEnter {
		m.view.disconnectModal = false
		if m.view.disconnectSel.chosen() == "Disconnect" {
			return m, m.disconnectSession()
		}
	}
	return m, nil
}

// disconnectSession aborts the in-flight probe/run and marks the REPL
// disconnected; entries stay on screen and the next command reconnects.
// No-op before dial completes (nothing to abort).
func (m *model) disconnectSession() tea.Cmd {
	if m.view.cancel == nil {
		return nil
	}
	m.view.cancel()
	m.view.cancel = nil
	m.view.ctx = nil
	m.view.connState = connDisconnected
	m.view.connLogs = nil
	m.view.connErr = ""
	return nil
}

// needsAddrChoice reports whether the profile has both a domain and a
// distinct IP — the only case the address dialog is useful.
func (m *model) needsAddrChoice() bool {
	if m.store == nil {
		return false
	}
	p, ok := m.selectedProfile()
	if !ok {
		return false
	}
	return p.Host != "" && p.IP != "" && p.Host != p.IP
}

// primeDial opens the address (if the profile has both) or protocol
// dialog for a fresh connection. New Run defers this until the first
// command; New Shell raises it immediately.
func (m *model) primeDial() {
	if m.needsAddrChoice() {
		m.view.dialPhase = dialAddr
		m.view.addrSel = newSelect("address", "auto", "ip", "domain")
		return
	}
	// Only one address: pre-fill connect and go straight to protocol.
	if p, ok := m.selectedProfile(); ok {
		switch {
		case p.IP != "" && p.Host == p.IP:
			m.view.connect = "ip"
		case p.Host != "":
			m.view.connect = "domain"
		case p.IP != "":
			m.view.connect = "ip"
		}
	}
	m.view.dialPhase = dialProto
	m.view.protoSel = newSelect("protocol", protoOptions()...)
}

// beginSessionView opens a new shell or run REPL. Shell primes the dial
// dialogs immediately; run waits — the command is entered first, then the
// dial choice, probe, and run (launchCommand stages it as pendingCmd).
func (m *model) beginSessionView(mode svMode) tea.Cmd {
	m.sessEpoch++
	in := newInput("", false)
	in.Prompt = "$ "
	m.view = sessionViewState{mode: mode, epoch: m.sessEpoch, input: in, startedAt: time.Now()}
	m.page = pageSessionView
	m.contentFocused = true
	m.pageErr = ""
	if mode == svShell {
		m.primeDial()
	}
	// Full clean frame: a fresh session must not inherit any content or
	// residue (raw shell output, partial repaint) from the last one.
	return m.redrawCmd()
}

// closeSession leaves the session view. Output was display-only, so
// there is nothing to save: Esc leaves directly, without prompting.
func (m *model) closeSession() {
	if m.view.cancel != nil {
		m.view.cancel()
		m.view.cancel = nil
	}
	m.goHome()
}

// sessionBack steps the session view back one phase; always handled —
// dialogs step back, the REPL exits the page.
func (m *model) sessionBack() bool {
	if m.view.palette != nil {
		m.view.palette = nil
		m.lastEsc = time.Time{}
		return true
	}
	if m.view.disconnectModal {
		m.view.disconnectModal = false
		m.lastEsc = time.Time{} // closing a modal isn't a page step
		return true
	}
	switch m.view.dialPhase {
	case dialProto:
		if m.needsAddrChoice() {
			m.view.dialPhase = dialAddr
			return true
		}
		m.closeSession()
		return true
	case dialAddr:
		m.closeSession()
		return true
	}
	// REPL: Esc leaves directly — output is display-only, never stored.
	m.closeSession()
	return true
}
