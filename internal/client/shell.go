package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// shellOutput is where remote stdout lands — a var so tests (and the TUI
// recording layer) can capture the stream. Stdout only, always OSC52-filtered
// (M6): remote output can never touch our clipboard.
var shellOutput io.Writer = os.Stdout

// SetShellOutput redirects remote stdout (after OSC 52 filtering) to w and
// returns a function that restores the previous writer. The TUI recording
// layer uses this to tee the live shell into the vault transcript.
func SetShellOutput(w io.Writer) func() {
	prev := shellOutput
	shellOutput = w
	return func() { shellOutput = prev }
}

// shellStdin overrides where keystrokes are read from (the TUI embeds the
// shell in a content pane and feeds bubbletea KeyMsg through a pipe). nil
// = os.Stdin. When set, runShellPumps also skips term.MakeRaw — the host
// program already owns the terminal.
var shellStdin io.Reader

// SetShellStdin redirects the shell's stdin source and returns a function
// that restores the previous reader.
func SetShellStdin(r io.Reader) func() {
	prev := shellStdin
	shellStdin = r
	return func() { shellStdin = prev }
}

// shellSize overrides the PTY dimensions sent in Hello. 0x0 = use the
// real terminal size (standalone mode).
var shellCols, shellRows int

// SetShellSize pins the PTY size for the next shell session (TUI embed —
// the content pane dimensions, not the full terminal). Returns a function
// that restores auto-sizing.
func SetShellSize(cols, rows int) func() {
	prevC, prevR := shellCols, shellRows
	shellCols, shellRows = cols, rows
	return func() { shellCols, shellRows = prevC, prevR }
}

// detachByte (Ctrl+]) closes the local end while the remote bash keeps
// running — the detach primitive (spec §4.9).
const detachByte = 0x1d

// Shell runs the interactive PTY session (spec §5.7, §6.3): auto-failover
// across protocols, reconnect with backoff (max 10 attempts, only while a
// keystroke landed in the last 10 minutes), a fresh shell on every
// reconnect. verifier is the pre-derived 32B passphrase key (no Argon2 per
// connection); pinned disables failover; onReconnect fires after each
// successful reconnect.
func Shell(ctx context.Context, p vault.Profile, verifier []byte, pinned string, onReconnect func(attempt int)) (int, error) {
	notice := func(msg string) { fmt.Fprintln(os.Stderr, msg) }
	if shellStdin != nil {
		// TUI embed: stderr writes would corrupt the alt-screen. Errors
		// already reach the TUI via the waiting channel; notices are noise.
		notice = func(string) {}
	}
	return shellLoop(ctx, p, verifier, ShellHooks{
		Pinned:      pinned,
		OnReconnect: onReconnect,
		Notice:      notice,
	})
}

// startStdinPump reads os.Stdin once for the whole shell session (survives
// reconnects) and pushes chunks to the returned channel. The consumer side
// swaps per connection; the producer never restarts, so a reconnect's new
// pump never races the old one for bytes. onLocal fires per keystroke.
func startStdinPump(onLocal func()) <-chan []byte {
	ch := make(chan []byte, 32)
	go func() {
		defer close(ch)
		// captured once: tests may swap os.Stdin after we start. An
		// injected reader (TUI embed) takes precedence.
		stdin := io.Reader(os.Stdin)
		if shellStdin != nil {
			stdin = shellStdin
		}
		buf := make([]byte, 4096)
		for {
			n, err := stdin.Read(buf)
			if n > 0 {
				if onLocal != nil {
					onLocal()
				}
				data := make([]byte, n)
				copy(data, buf[:n])
				ch <- data
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}

// runShellPumps is the live shell session after Ack: raw mode, the stdin
// consumer (Ctrl+] detach), and the filtered output loop. stdinCh is the
// long-lived pump from shellLoop; done is closed by the caller when this
// connection ends so the consumer stops before a reconnect's new pump
// starts (no two consumers racing for the same bytes). onLocal (nil-safe)
// fires on every local keystroke — shellLoop's idle-detach clock (spec §6.3).
func runShellPumps(rw io.ReadWriteCloser, stdinCh <-chan []byte, done <-chan struct{}, onLocal func()) (int, error) {
	fw := protocol.NewFrameWriter(rw)
	// Raw mode only when stdin really is a TTY and we own the terminal —
	// piped stdin (e2e, tests) and an injected reader (TUI embed) skip it.
	if shellStdin == nil {
		if fd := os.Stdin.Fd(); term.IsTerminal(int(fd)) {
			old, err := term.MakeRaw(int(fd))
			if err == nil {
				defer func() { _ = term.Restore(int(fd), old) }()
			}
		}
	}

	// stdin consumer: local input → Stdin frames; Ctrl+] detaches. Stops
	// on done (connection over) or write failure — the producer keeps
	// running for the next connection.
	go func() {
		for {
			select {
			case <-done:
				return
			case data, ok := <-stdinCh:
				if !ok {
					return
				}
				for i, b := range data {
					if b == detachByte {
						if i > 0 {
							_ = fw.Write(protocol.TypeStdin, data[:i])
						}
						_ = rw.Close()
						return
					}
				}
				if err := fw.Write(protocol.TypeStdin, data); err != nil {
					return
				}
			}
		}
	}()

	// main loop: remote output → filtered stdout; Exit/Error → done. This
	// is a live PTY: OSC (clipboard/title/hyperlink) is still stripped on
	// every path (spec §4.14), but DEC private-mode CSI toggles pass
	// through — full-screen programs (vim, less, tmux) cannot work without
	// them. The residual risk (a hostile server reconfiguring terminal
	// modes during an interactive session) is documented in osc52.go and
	// audit.md M-2.
	// Filter: TUI-embedded (injected stdin) strips all CSI except SGR color
	// so the remote can't corrupt bubbletea's alt-screen; standalone passes
	// DEC private modes through for full-screen programs.
	filter := newPTYFilter()
	if shellStdin != nil {
		filter = newTUIFilter()
	}
	for {
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			return 0, errors.New("connection lost")
		}
		switch typ {
		case protocol.TypeStdout:
			if _, err := shellOutput.Write(filter.filter(payload)); err != nil {
				return 0, err
			}
		case protocol.TypeExit:
			var e protocol.ExitMsg
			if err := json.Unmarshal(payload, &e); err != nil {
				return 0, err
			}
			return e.Code, nil
		case protocol.TypeError:
			return 0, mapWireError(payload)
		}
	}
}
