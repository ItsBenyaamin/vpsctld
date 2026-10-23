package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/muesli/cancelreader"
	"golang.org/x/term"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/shellpalette"
	"vpscontroller/internal/vault"
)

// detachByte (Ctrl+]) closes the connection and stops the loop: the
// server SIGHUPs the remote shell (kill-on-disconnect), exactly like
// closing an ssh connection — the caller returns to its prompt (spec §4.9).
const detachByte = 0x1d

// paletteByte is Ctrl+P: intercepted only when a palette config is set, so
// the CLI shell keeps passing it through to the remote.
const paletteByte = 0x10

// errDetach surfaces a Ctrl+] detach up through the pumps. shellLoop
// treats it as a clean stop — never a reconnect.
var errDetach = errors.New("detached")

// ShellHooks are shellLoop's extension points: pinned transport, the
// keystroke clock that gates reconnects, the TUI's reconnect notice, an
// optional renderer for retry notices (spec §6.3), an optional tee that
// receives the same filtered stream written to stdout (the TUI's
// transcript recorder), and an optional Ctrl+P command palette (set only
// by the TUI; a nil Palette leaves Ctrl+P for the remote, as ssh does).
type ShellHooks struct {
	Pinned      string
	LastInput   func() time.Time
	OnReconnect func(attempt int)
	Notice      func(msg string)
	Tee         io.Writer
	Palette     *shellpalette.Config
}

// Shell runs the interactive PTY session (spec §5.7, §6.3): auto-failover
// across protocols, reconnect with backoff (max 10 attempts, only while a
// keystroke landed in the last 10 minutes), a fresh shell on every
// reconnect. verifier is the pre-derived 32B passphrase key (no Argon2 per
// connection); hooks carries the pin, reconnect notice, and optional
// transcript tee (see ShellHooks).
func Shell(ctx context.Context, p vault.Profile, verifier []byte, hooks ShellHooks) (int, error) {
	if hooks.Notice == nil {
		msg := os.Stderr
		hooks.Notice = func(s string) { fmt.Fprintln(msg, s) }
	}
	return shellLoop(ctx, p, verifier, hooks)
}

// termEnv is the TERM the remote session runs with. It is deliberately not
// the local $TERM: modern terminals (xterm-ghostty, xterm-kitty) have no
// terminfo on a stock VPS, which silently breaks clear and readline's
// Ctrl+L. xterm-256color is installed everywhere and carries clear/colors.
func termEnv() string { return "xterm-256color" }

// startStdinPump reads os.Stdin once for the whole shell session (survives
// reconnects) and pushes chunks to the returned channel. The consumer side
// swaps per connection; the producer never restarts, so a reconnect's new
// pump never races the old one for bytes. onLocal fires per keystroke.
// The returned stop cancels a blocked read and any pending send: after the
// session ends the pump must let go of os.Stdin, or it races the TUI's
// input reader for the same fd and steals keys forever (the frozen-TUI
// bug).
func startStdinPump(onLocal func()) (<-chan []byte, func()) {
	ch := make(chan []byte, 32)
	stopCh := make(chan struct{})
	// captured once: tests may swap os.Stdin after we start.
	var r io.Reader = os.Stdin
	var cancelRead func()
	if cr, err := cancelreader.NewReader(os.Stdin); err == nil {
		r = cr
		cancelRead = func() { _ = cr.Cancel() }
	}
	go func() {
		defer close(ch)
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if onLocal != nil {
					onLocal()
				}
				data := make([]byte, n)
				copy(data, buf[:n])
				select {
				case ch <- data:
				case <-stopCh:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	stop := func() {
		close(stopCh)
		if cancelRead != nil {
			cancelRead()
		}
	}
	return ch, stop
}

// stdinKeys adapts the long-lived stdin channel to shellpalette.Keys. It
// never reads ahead, so leftover bytes can be forwarded after the palette.
type stdinKeys struct {
	ch      <-chan []byte
	pending []byte
}

func (k *stdinKeys) Next() (byte, error) {
	for len(k.pending) == 0 {
		data, ok := <-k.ch
		if !ok {
			return 0, io.EOF
		}
		k.pending = data
	}
	b := k.pending[0]
	k.pending = k.pending[1:]
	return b, nil
}

func (k *stdinKeys) NextTimeout(d time.Duration) (byte, bool) {
	if len(k.pending) == 0 {
		select {
		case data, ok := <-k.ch:
			if !ok {
				return 0, false
			}
			k.pending = data
		case <-time.After(d):
			return 0, false
		}
	}
	b := k.pending[0]
	k.pending = k.pending[1:]
	return b, true
}

// winchC returns the SIGWINCH source. Tests swap it for a fake channel.
var winchC = func() <-chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	return ch
}

// termSize reads the terminal size — a seam for tests.
var termSize = term.GetSize

// paletteWriter is where the Ctrl+P palette draws (stdout in real use).
var paletteWriter io.Writer = os.Stdout

// watchResize forwards terminal resizes to the remote PTY (ssh parity):
// every SIGWINCH → a TypeResize frame with the current size. FrameWriter
// serializes against the stdin consumer's writes. Stops on done.
func watchResize(sig <-chan os.Signal, fw *protocol.FrameWriter, fd int, done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		case <-sig:
			cols, rows, err := termSize(fd)
			if err != nil || cols <= 0 || rows <= 0 {
				continue
			}
			_ = fw.JSON(protocol.TypeResize, protocol.Resize{Cols: cols, Rows: rows})
		}
	}
}

// runShellPumps is the live shell session after Ack: raw mode, the stdin
// consumer (Ctrl+] detach, Ctrl+P palette), the resize watcher, and the
// filtered output loop. stdinCh is the long-lived pump from shellLoop; done
// is closed by the caller when this connection ends so the consumers stop
// before a reconnect's new pump starts (no two consumers racing for the
// same bytes). onLocal (nil-safe) fires on every local keystroke —
// shellLoop's idle-detach clock (spec §6.3). out is where remote output
// lands (nil = os.Stdout); tee additionally receives the same bytes (the
// TUI's transcript recorder) even while the palette owns the screen;
// palette nil leaves Ctrl+P alone for the remote.
func runShellPumps(rw io.ReadWriteCloser, stdinCh <-chan []byte, done <-chan struct{}, onLocal func(), out io.Writer, tee io.Writer, palette *shellpalette.Config) (int, error) {
	fw := protocol.NewFrameWriter(rw)
	if out == nil {
		out = os.Stdout
	}
	// Raw mode only when stdin really is a TTY — piped stdin (e2e, tests)
	// skips it. Everything is passthrough in raw mode: ctrl+c is the byte
	// 0x03 to the remote PTY (its SIGINT), never a local action — exactly
	// like ssh.
	if fd := os.Stdin.Fd(); term.IsTerminal(int(fd)) {
		old, err := term.MakeRaw(int(fd))
		if err == nil {
			defer func() { _ = term.Restore(int(fd), old) }()
		}
	}

	// detached closes before the conn so the read loop can tell a Ctrl+]
	// detach from a transport loss.
	detached := make(chan struct{})

	// stdin consumer: local input → Stdin frames; Ctrl+] detaches and
	// Ctrl+P opens the command palette (when the TUI configured one). The
	// palette reads keys from the same channel, so no second reader ever
	// touches os.Stdin. Stops on done (connection over) or write failure —
	// the producer keeps running for the next connection.
	var paletteActive atomic.Bool
	go func() {
		keys := &stdinKeys{ch: stdinCh}
		for {
			select {
			case <-done:
				return
			case data, ok := <-stdinCh:
				if !ok {
					return
				}
				stop := false
				for i, b := range data {
					if b == detachByte {
						if i > 0 {
							_ = fw.Write(protocol.TypeStdin, data[:i])
						}
						close(detached)
						_ = rw.Close()
						return
					}
					if palette == nil || b != paletteByte {
						continue
					}
					if i > 0 {
						if err := fw.Write(protocol.TypeStdin, data[:i]); err != nil {
							return
						}
					}
					keys.pending = append([]byte(nil), data[i+1:]...)
					paletteActive.Store(true)
					line, ok := shellpalette.Run(palette, keys, paletteWriter)
					paletteActive.Store(false)
					if ok && line != "" {
						if err := fw.Write(protocol.TypeStdin, []byte(line+"\n")); err != nil {
							return
						}
					}
					if len(keys.pending) > 0 {
						if err := fw.Write(protocol.TypeStdin, keys.pending); err != nil {
							return
						}
						keys.pending = nil
					}
					stop = true
					break
				}
				if stop {
					continue
				}
				if err := fw.Write(protocol.TypeStdin, data); err != nil {
					return
				}
			}
		}
	}()

	// ssh parity: window resizes reach the remote PTY mid-session.
	if fd := os.Stdin.Fd(); term.IsTerminal(int(fd)) {
		go watchResize(winchC(), fw, int(fd), done)
	}

	// main loop: remote output → filtered stdout; Exit/Error → done. This
	// is a live PTY: OSC (clipboard/title/hyperlink) is still stripped on
	// every path (spec §4.14), but DEC private-mode CSI toggles pass
	// through — full-screen programs (vim, less, tmux) cannot work without
	// them. The residual risk (a hostile server reconfiguring terminal
	// modes during an interactive session) is documented in osc52.go and
	// audit.md M-2.
	filter := newPTYFilter()
	for {
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			select {
			case <-detached:
				return 0, errDetach
			default:
			}
			return 0, errors.New("connection lost")
		}
		switch typ {
		case protocol.TypeStdout:
			filtered := filter.filter(payload)
			// The palette owns the screen while it is open; remote output
			// still reaches the transcript tee.
			if !paletteActive.Load() {
				if _, err := out.Write(filtered); err != nil {
					return 0, err
				}
			}
			if tee != nil {
				if _, err := tee.Write(filtered); err != nil {
					return 0, err
				}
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
