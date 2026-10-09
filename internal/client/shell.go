package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/term"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// shellOutput is where remote stdout lands — a var so tests (and the TUI
// recording layer) can capture the stream. Stdout only, always OSC52-filtered
// (M6): remote output can never touch our clipboard.
var shellOutput io.Writer = os.Stdout

// detachByte (Ctrl+]) closes the local end while the remote bash keeps
// running — the detach primitive (spec §4.9).
const detachByte = 0x1d

// Shell runs the interactive PTY session (spec §5.7) until the remote exits,
// the connection drops, or the user detaches with Ctrl+]. verifier is the
// pre-derived 32B passphrase key (no Argon2 per connection); onReconnect is
// nil for the plain run; Task 16's reconnect loop wraps this function.
func Shell(ctx context.Context, p vault.Profile, verifier []byte, onReconnect func(attempt int)) (int, error) {
	_ = onReconnect // layering point for Task 16
	rw, err := dialFor(ctx, p)
	if err != nil {
		return 0, err
	}
	defer rw.Close()
	fw := protocol.NewFrameWriter(rw)
	if err := doChallenge(rw, fw, verifier); err != nil {
		return 0, err
	}
	op, err := freshOpID()
	if err != nil {
		return 0, err
	}
	cols, rows := 80, 24
	if wdt, hgt, err := term.GetSize(int(os.Stdin.Fd())); err == nil && wdt > 0 && hgt > 0 {
		cols, rows = wdt, hgt
	}
	if err := fw.JSON(protocol.TypeHello, protocol.Hello{
		Session: "shell", OpID: op, Ts: time.Now().Unix(), Cols: cols, Rows: rows,
	}); err != nil {
		return 0, err
	}
	// Ack first, then switch the TTY into raw mode (never in parallel — spec §4.9).
	typ, payload, err := protocol.ReadFrame(rw)
	if err != nil {
		return 0, err
	}
	if typ == protocol.TypeError {
		return 0, mapWireError(payload)
	}
	if typ != protocol.TypeAck {
		return 0, errors.New("expected ack from server")
	}
	return runShellPumps(rw)
}

// runShellPumps is the live shell session after Ack: raw mode, the stdin
// pump (Ctrl+] detach), and the filtered output loop — shared by Shell and
// shellLoop's reconnect path (spec §5.7, §6.3).
func runShellPumps(rw io.ReadWriteCloser) (int, error) {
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
