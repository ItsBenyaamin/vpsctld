package server

import (
	"encoding/json"
	"log"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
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
	rows, cols := clampWinsize(s.h.Rows, s.h.Cols)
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

// shellInputQueue bounds how many stdin frames may sit between the reader and
// the PTY writer. The byte budget (shellInputBytesCap) is the real limit; the
// channel is only the carrier.
const shellInputQueue = 64

// shellInputBytesCap caps the client input buffered for a PTY whose reader has
// stalled. Past it, input is dropped (with one log line) instead of growing
// without bound or blocking the frame reader.
const shellInputBytesCap = 1 << 20

// End-to-end liveness for a shell. A proxy in front of the daemon may keep the
// backend connection open after the client is gone, so a transport read never
// errors — the session slot then stays busy until the 10-minute idle close.
// Clients that speak liveness send TypePing; once the server has seen one, it
// requires a frame at least every livenessTimeout and tears the session down
// otherwise. The server's Pong (sent for every Ping) is also the signal that
// keeps the client's own read deadline fed. Older clients never ping, so they
// keep the previous idle-only behavior. Variables (not consts) so tests can
// shrink them.
var (
	shellLivenessTick    = 5 * time.Second
	shellLivenessTimeout = 45 * time.Second
)

// watchShellLiveness closes a shell whose client has gone silent. stop is the
// clientLost channel, so the watcher exits with the session.
func watchShellLiveness(last *atomic.Int64, stop <-chan struct{}, lost func()) {
	t := time.NewTicker(shellLivenessTick)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if time.Since(time.Unix(0, last.Load())) > shellLivenessTimeout {
				log.Printf("shell client silent for %s — tearing down", shellLivenessTimeout)
				lost()
				return
			}
		}
	}
}

// pumpClientToPTY feeds client frames into the PTY. The frame reader never
// blocks on the PTY: a foreground process that stops reading stdin fills the
// kernel PTY queue, and blocking the reader there means a lost client (or the
// idle close) is never noticed — the session slot then leaks until the process
// exits. So reads stay on one goroutine, PTY writes happen on another behind a
// bounded queue, and a lost client (or a broken PTY write) closes the returned
// channel, waking shell to signal the tree down.
func pumpClientToPTY(s session, ptmx *os.File) <-chan struct{} {
	clientLost := make(chan struct{})
	var once sync.Once
	fail := func() {
		once.Do(func() { close(clientLost) })
		// Closing the master is what stops the PTY pump early; the process
		// group kill in shell is what makes a blocked read/write return.
		_ = ptmx.Close()
	}

	input := make(chan []byte, shellInputQueue)
	var queued atomic.Int64 // bytes accepted but not yet handed to the PTY

	// PTY writer: the only goroutine that may block on the terminal. A write
	// error means every slave holder is gone (bash exited), which ends the
	// session just like a lost client.
	go func() {
		for {
			select {
			case <-clientLost:
				return
			case payload, ok := <-input:
				if !ok {
					return
				}
				queued.Add(-int64(len(payload)))
				if _, err := ptmx.Write(payload); err != nil {
					fail()
					return
				}
			}
		}
	}()

	// Pong replies are coalesced and written off the reader goroutine: a
	// blocked stdout write must never wedge the reader, because the reader is
	// what detects a lost client. One pending pong is enough liveness signal.
	pong := make(chan struct{}, 1)
	go func() {
		for range pong {
			if s.fw.write(protocol.TypePong, nil) != nil {
				return
			}
		}
	}()

	go func() {
		defer close(pong)
		defer close(input)
		overflowed := false // reader-local: log the drop once per session
		var lastRead atomic.Int64
		lastRead.Store(time.Now().UnixNano())
		var live atomic.Bool // armed by the first client ping (see below)
		drop := func(n int) {
			queued.Add(-int64(n))
			if !overflowed {
				overflowed = true
				log.Printf("shell stdin queue full (>%d bytes) — dropping input", shellInputBytesCap)
			}
		}
		for {
			typ, payload, err := s.readFrame()
			if err != nil {
				fail()
				return
			}
			lastRead.Store(time.Now().UnixNano())
			switch typ {
			case protocol.TypeDetach:
				// Explicit Ctrl+] detach: tear down now. A proxy may never
				// propagate the client's close, so this frame is the only
				// reliable signal the session is over.
				fail()
				return
			case protocol.TypeStdin:
				if queued.Add(int64(len(payload))) > shellInputBytesCap {
					drop(len(payload))
					continue
				}
				select {
				case input <- payload:
				default:
					drop(len(payload))
				}
			case protocol.TypeResize:
				var rs protocol.Resize
				if json.Unmarshal(payload, &rs) == nil && rs.Cols > 0 && rs.Rows > 0 {
					_ = pty.Setsize(ptmx, &pty.Winsize{Rows: clampDim(rs.Rows, 24), Cols: clampDim(rs.Cols, 80)})
				}
			case protocol.TypePing:
				// A ping proves this client speaks end-to-end liveness.
				// Arm the watchdog on the first one only.
				if live.CompareAndSwap(false, true) {
					go watchShellLiveness(&lastRead, clientLost, fail)
				}
				select {
				case pong <- struct{}{}:
				default:
				}
			}
		}
	}()
	return clientLost
}

// maxWinsizeDim caps a client-supplied terminal dimension: beyond it a
// terminal is unusable anyway, and the cap keeps every value far from the
// uint16 boundary.
const maxWinsizeDim = 1000

// clampDim bounds one dimension of a client-controlled winsize. A zero or
// negative value falls back to the default (a raw uint16 cast of -1 would
// yield 65535, and of a wrapped int would yield 0 → a 0-row PTY); anything
// above maxWinsizeDim is capped.
func clampDim(v, fallback int) uint16 {
	if v <= 0 {
		return uint16(fallback)
	}
	if v > maxWinsizeDim {
		return maxWinsizeDim
	}
	return uint16(v)
}

func clampWinsize(rows, cols int) (uint16, uint16) {
	return clampDim(rows, 24), clampDim(cols, 80)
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
