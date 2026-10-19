package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/creack/pty"

	"vpscontroller/internal/protocol"
)

// shell runs an interactive bash in a PTY (spec §5.7): winsize from Hello,
// Stdin ↔ PTY, PTY → Stdout streaming, exactly one TypeExit. Kill-on-
// disconnect: a lost client signals the process tree down (closing the PTY
// alone never wakes a blocking read on the non-pollable master fd — that
// leaked the session slot). Kill-on-idle and the idle arm are unchanged.
func (c *Core) shell(ctx context.Context, fw *frameWriter, rw io.Reader, entry *opEntry, h protocol.Hello) error {
	rows, cols := uint16(h.Rows), uint16(h.Cols)
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}
	cmd := exec.Command("/bin/bash")
	// ssh parity: the client's TERM reaches the remote environment —
	// without it `clear` fails and every program drops colors.
	if h.Term != "" {
		cmd.Env = append(os.Environ(), "TERM="+h.Term)
	}
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: rows, Cols: cols})
	if err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot start shell"})
		return writeExit(fw, entry, 127)
	}
	defer func() { _ = ptmx.Close() }()

	// PTY → Stdout frames (the only direction that exists on this wire —
	// stdin is never echoed back into any recording, spec §4.14).
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		buf := make([]byte, maxStdoutChunk)
		for {
			n, rerr := ptmx.Read(buf)
			if n > 0 {
				b, eerr := protocol.EncodeFrame(protocol.TypeStdout, buf[:n])
				if eerr != nil {
					return
				}
				if fw.raw(b) != nil {
					return
				}
				entry.record(b)
			}
			if rerr != nil {
				return // bash exited (EIO) — every slave holder is gone
			}
		}
	}()

	// client frames → PTY; a lost client (or a broken PTY write) wakes the
	// main goroutine to signal the tree down.
	clientLost := make(chan struct{})
	go func() {
		for {
			typ, payload, err := protocol.ReadFrame(rw)
			fw.touch()
			if err != nil {
				close(clientLost)
				_ = ptmx.Close()
				return
			}
			switch typ {
			case protocol.TypeStdin:
				if _, err := ptmx.Write(payload); err != nil {
					close(clientLost)
					_ = ptmx.Close()
					return
				}
			case protocol.TypeResize:
				var rs protocol.Resize
				if json.Unmarshal(payload, &rs) == nil && rs.Cols > 0 && rs.Rows > 0 {
					_ = pty.Setsize(ptmx, &pty.Winsize{Rows: uint16(rs.Rows), Cols: uint16(rs.Cols)})
				}
			case protocol.TypePing:
				_ = fw.write(protocol.TypePong, nil)
			}
		}
	}()

	// shutdown signals the whole process group (pty.Start makes bash the
	// group leader) and waits for the pump: the PTY read only returns EIO
	// once every slave holder is gone. SIGHUP first (bash resends it to
	// its jobs); SIGKILL if the pump is still stuck. Only this goroutine
	// signals — never after cmd.Wait freed the pid for reuse.
	shutdown := func() {
		if cmd.Process == nil {
			return
		}
		pid := cmd.Process.Pid
		_ = syscall.Kill(-pid, syscall.SIGHUP)
		select {
		case <-pumpDone:
		case <-time.After(2 * time.Second):
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			<-pumpDone
		}
	}
	select {
	case <-pumpDone: // bash exited
	case <-clientLost:
		shutdown()
	case <-ctx.Done(): // connection torn down
		shutdown()
	}
	_ = ptmx.Close()
	code := 0
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
			if code < 0 {
				code = 137 // killed by signal (SIGHUP on disconnect)
			}
		} else {
			code = 127
		}
	}
	return writeExit(fw, entry, code)
}
