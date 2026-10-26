package server

import (
	"encoding/json"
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
// Before that teardown the shell's working directory is filed under
// Hello.ShellID, so a reconnect of the same shell starts there.
func (c *Core) shell(cc connCtx) error {
	s := newSession(cc)
	rows, cols := uint16(s.h.Rows), uint16(s.h.Cols)
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}
	cmd := s.command(s.ctx, "/bin/bash")
	// A reconnect carries the same ShellID: start the replacement shell where
	// the lost PTY was, when that directory is still usable.
	if dir := c.resumeShellCwd(s.h.ShellID); dir != "" {
		cmd.Dir = dir
	}
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: rows, Cols: cols})
	if err != nil {
		return s.fail("cannot start shell", 127)
	}
	defer func() { _ = ptmx.Close() }()

	pumpDone := pumpPTYToFrames(ptmx, s.fw, s.entry)
	clientLost := pumpClientToPTY(s, ptmx)

	select {
	case <-pumpDone:
		// Either bash exited on its own, or the client pump closed the PTY
		// to unblock this read — a lost client can surface as pumpDone and
		// win the select, so the directory must be filed here too. After a
		// real exit the process is a zombie and the read yields nothing.
		c.rememberShellCwd(s.h.ShellID, processCwd(cmd))
	case <-clientLost:
		// Read the cwd BEFORE signaling: the process (and its /proc entry)
		// must still exist, and a reconnect may reuse it.
		c.rememberShellCwd(s.h.ShellID, processCwd(cmd))
		shutdownProcessGroup(cmd, pumpDone)
	case <-s.ctx.Done(): // connection torn down
		c.rememberShellCwd(s.h.ShellID, processCwd(cmd))
		shutdownProcessGroup(cmd, pumpDone)
	}
	_ = ptmx.Close()
	waitDone := make(chan int, 1)
	go func() { waitDone <- exitCodeFromWait(cmd.Wait()) }()
	select {
	case code := <-waitDone:
		return writeExit(s.fw, s.entry, code)
	case <-time.After(processShutdownGrace):
		return writeExit(s.fw, s.entry, 137)
	}
}

// pumpPTYToFrames streams PTY output as Stdout frames (the only direction
// that exists on this wire — stdin is never echoed back into any recording,
// spec §4.14) and closes the returned channel when bash exits (EIO).
func pumpPTYToFrames(ptmx *os.File, fw *frameWriter, entry *opEntry) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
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
	return done
}

// pumpClientToPTY feeds client frames into the PTY; a lost client (or a
// broken PTY write) closes the returned channel, waking shell to signal the
// tree down.
func pumpClientToPTY(s session, ptmx *os.File) <-chan struct{} {
	clientLost := make(chan struct{})
	go func() {
		for {
			typ, payload, err := s.readFrame()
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
				_ = s.fw.write(protocol.TypePong, nil)
			}
		}
	}()
	return clientLost
}

// processShutdownGrace bounds each shutdown stage: SIGHUP, SIGKILL, and the
// final cmd.Wait. A stuck process must never hold the single session slot.
const processShutdownGrace = 2 * time.Second

// shutdownProcessGroup signals the whole process group (pty.Start makes bash
// the group leader) and waits for the pump: the PTY read only returns EIO
// once every slave holder is gone. SIGHUP first (bash resends it to its
// jobs); SIGKILL if the pump is still stuck, then give up after the second
// grace period. Only this goroutine signals — never after cmd.Wait freed the
// pid for reuse.
func shutdownProcessGroup(cmd *exec.Cmd, pumpDone <-chan struct{}) {
	if cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	_ = syscall.Kill(-pid, syscall.SIGHUP)
	select {
	case <-pumpDone:
	case <-time.After(processShutdownGrace):
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		select {
		case <-pumpDone:
		case <-time.After(processShutdownGrace):
		}
	}
}
