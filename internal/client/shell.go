package client

import (
	"context"
	"fmt"
	"encoding/json"
	"errors"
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

// detachByte (Ctrl+]) closes the local end while the remote bash keeps
// running — the detach primitive (spec §4.9).
const detachByte = 0x1d

// Shell runs the interactive PTY session (spec §5.7, §6.3): auto-failover
// across protocols, reconnect with backoff (max 10 attempts, only while a
// keystroke landed in the last 10 minutes), a fresh shell on every
// reconnect. verifier is the pre-derived 32B passphrase key (no Argon2 per
// connection); onReconnect fires after each successful reconnect.
func Shell(ctx context.Context, p vault.Profile, verifier []byte, onReconnect func(attempt int)) (int, error) {
	return shellLoop(ctx, p, verifier, ShellHooks{
		OnReconnect: onReconnect,
		Notice: func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
		},
	})
}

// runShellPumps is the live shell session after Ack: raw mode, the stdin
// pump (Ctrl+] detach), and the filtered output loop. onLocal (nil-safe)
// fires on every local keystroke — shellLoop's idle-detach clock (spec §6.3).
func runShellPumps(rw io.ReadWriteCloser, onLocal func()) (int, error) {
	fw := protocol.NewFrameWriter(rw)
	// captured once: the stdin pump runs concurrently with callers that may
	// swap os.Stdin (tests), so the pump must not re-read the package var.
	stdin := os.Stdin
	// Raw mode only when stdin really is a TTY — piped stdin (e2e, tests)
	// simply runs without it.
	if fd := stdin.Fd(); term.IsTerminal(int(fd)) {
		old, err := term.MakeRaw(int(fd))
		if err == nil {
			defer func() { _ = term.Restore(int(fd), old) }()
		}
	}

	// stdin pump: local input → Stdin frames; Ctrl+] detaches.
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stdin.Read(buf)
			if n > 0 {
				if onLocal != nil {
					onLocal()
				}
				data := buf[:n]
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
			if err != nil {
				return
			}
		}
	}()

	// main loop: remote output → filtered stdout; Exit/Error → done.
	filter := &oscFilter{}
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
