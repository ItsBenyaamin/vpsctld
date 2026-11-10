package server

import (
	"context"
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
// Stdin ↔ PTY, PTY → Stdout streaming, exactly one TypeExit. A transport loss
// parks the PTY instead of killing it (see shellpark.go): the client's next
// connection carries the same Hello.ShellID, so a blackholed link costs a
// reconnect, not the running command. An explicit TypeDetach (Ctrl+]) and the
// park TTL are the two ways a shell actually dies.
func (c *Core) shell(cc connCtx) error {
	s := newSession(cc)
	// A shell whose transport died moments ago is still running under this
	// ShellID: reattach to it rather than starting a second bash.
	if run := c.takeParkedShell(s.h.ShellID); run != nil {
		return c.serveShell(s, run, true)
	}
	rows, cols := clampWinsize(s.h.Rows, s.h.Cols)
	// The child is deliberately not bound to the connection context: parking
	// is what keeps it — and the command the user was running — alive across a
	// transport loss. An explicit detach, an exit, or the park TTL ends it.
	cmd := s.command(context.Background(), "/bin/bash")
	// A reconnect carries the same ShellID: start the replacement shell where
	// the lost PTY was, when that directory is still usable.
	if dir := c.resumeShellCwd(s.h.ShellID); dir != "" {
		cmd.Dir = dir
	}
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: rows, Cols: cols})
	if err != nil {
		return s.fail("cannot start shell", 127)
	}
	run := &shellRun{id: s.h.ShellID, proc: newShellProc(cmd, ptmx), sink: newShellSink()}
	run.pump = pumpPTYToFrames(ptmx, run.sink)
	return c.serveShell(s, run, false)
}

// serveShell attaches one transport to a shell run and drives it until the
// shell exits, the client leaves, or a reconnect evicts this attachment.
// Only an explicit detach or a dead PTY writes a TypeExit: a parked shell has
// no client left to read one.
func (c *Core) serveShell(s session, run *shellRun, resumed bool) error {
	rows, cols := clampWinsize(s.h.Rows, s.h.Cols)
	_ = pty.Setsize(run.proc.ptmx, &pty.Winsize{Rows: rows, Cols: cols})
	gen := run.sink.attach(s.fw, s.entry)
	att := c.noteAttached(run.id)
	defer c.releaseAttached(run.id, att)
	if resumed {
		log.Printf("shell reattached (id=%s)", run.id)
	}
	lost, stop := pumpClientToPTY(s, run.proc.ptmx)
	defer stop()
	// Replay what the parked shell produced in the background: a client that
	// stops reading must not keep this select from reacting to a lost link.
	go run.sink.flush(gen)

	select {
	case <-run.pump:
		// bash exited on its own, or the PTY write failed: reap and report.
		c.rememberShellCwd(run.id, processCwd(run.proc.cmd))
		return writeExit(s.fw, s.entry, exitWithin(run.proc, false, run.pump))
	case reason := <-lost:
		switch reason {
		case shellLostPTY:
			return writeExit(s.fw, s.entry, exitWithin(run.proc, false, run.pump))
		case shellDetach:
			// Ctrl+]: the ssh-like ending. The tree goes now, and nothing is
			// parked for a reconnect.
			c.rememberShellCwd(run.id, processCwd(run.proc.cmd))
			return writeExit(s.fw, s.entry, exitWithin(run.proc, true, run.pump))
		default:
			return c.parkOrKill(run)
		}
	case <-att.evict:
		// A reconnect of the same shell is waiting for the slot.
		return c.parkOrKill(run)
	case <-s.ctx.Done():
		// The mux tore the connection down (idle close, transport gone).
		return c.parkOrKill(run)
	}
}

// parkOrKill hands the run to the park registry so the next connection with the
// same ShellID resumes it, or tears it down when it cannot be resumed.
func (c *Core) parkOrKill(run *shellRun) error {
	c.rememberShellCwd(run.id, processCwd(run.proc.cmd))
	if c.parkShell(run) {
		return nil
	}
	c.killRun(run)
	return nil
}

// pumpPTYToFrames streams PTY output as Stdout frames (the only direction
// that exists on this wire — stdin is never echoed back into any recording,
// spec §4.14) and closes the returned channel when bash exits (EIO). Output
// goes through the sink, which routes it to the attached transport or buffers
// it while the shell is parked.
func pumpPTYToFrames(ptmx *os.File, sink *shellSink) <-chan struct{} {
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
				if sink.write(b) != nil {
					return
				}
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
// requires a frame at least every livenessTimeout and stops feeding the
// session otherwise (the PTY is parked, not killed — see shellpark.go). The
// server's Pong (sent for every Ping) is also the signal that keeps the
// client's own read deadline fed. Older clients never ping, so they keep the
// previous idle-only behavior. Variables (not consts) so tests can shrink them.
//
// The timeout is short on purpose: the client's read deadline is shorter
// still, so a blackholed link usually reattaches before the daemon notices —
// and the reconnect evicts this attachment rather than waiting for it.
var (
	shellLivenessTick    = 2 * time.Second
	shellLivenessTimeout = 10 * time.Second
)

// watchShellLiveness parks a shell whose client has gone silent. stop is
// closed when the client pump exits, so the watcher never outlives the
// connection.
func watchShellLiveness(last *atomic.Int64, stop <-chan struct{}, lost func()) {
	t := time.NewTicker(shellLivenessTick)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if time.Since(time.Unix(0, last.Load())) > shellLivenessTimeout {
				log.Printf("shell client silent for %s — parking", shellLivenessTimeout)
				lost()
				return
			}
		}
	}
}

// shellLoss is why a client pump stopped feeding the PTY. It decides what
// happens to the shell: park it, kill it, or reap it.
type shellLoss int

const (
	// shellLostTransport: the transport died (read error, deadline, liveness
	// timeout). The shell is worth parking — the client will try to come back.
	shellLostTransport shellLoss = iota
	// shellDetach: the client asked to detach (Ctrl+]) — tear the tree down.
	shellDetach
	// shellLostPTY: every slave holder is gone (bash exited) — just reap it.
	shellLostPTY
)

// pumpClientToPTY feeds client frames into the PTY. The frame reader never
// blocks on the PTY: a foreground process that stops reading stdin fills the
// kernel PTY queue, and blocking the reader there means a lost client (or the
// idle close) is never noticed — the session slot then leaks until the process
// exits. So reads stay on one goroutine, PTY writes happen on another behind a
// bounded queue, and the returned channel reports why feeding stopped. stop
// halts this connection's input path without touching the PTY, so a parked
// shell cannot be typed into by a transport that is only presumed dead.
func pumpClientToPTY(s session, ptmx *os.File) (<-chan shellLoss, func()) {
	lost := make(chan shellLoss, 1)
	stop := make(chan struct{})
	var lostOnce, stopOnce sync.Once
	signal := func(r shellLoss) { lostOnce.Do(func() { lost <- r }) }
	halt := func() { stopOnce.Do(func() { close(stop) }) }

	input := make(chan []byte, shellInputQueue)
	var queued atomic.Int64 // bytes accepted but not yet handed to the PTY

	// PTY writer: the only goroutine that may block on the terminal. A write
	// error means every slave holder is gone (bash exited), which ends the
	// session just like a lost client.
	go func() {
		for {
			select {
			case <-stop:
				return
			case payload, ok := <-input:
				if !ok {
					return
				}
				queued.Add(-int64(len(payload)))
				if _, err := ptmx.Write(payload); err != nil {
					signal(shellLostPTY)
					halt()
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
		for {
			select {
			case <-stop:
				return
			case <-pong:
				if s.fw.write(protocol.TypePong, nil) != nil {
					return
				}
			}
		}
	}()

	go func() {
		defer halt()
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
				// A transport read error is the client vanishing behind a
				// dead link: keep the PTY, it will be parked.
				signal(shellLostTransport)
				return
			}
			lastRead.Store(time.Now().UnixNano())
			switch typ {
			case protocol.TypeDetach:
				// Explicit Ctrl+] detach: tear down now. A proxy may never
				// propagate the client's close, so this frame is the only
				// reliable signal the session is over.
				signal(shellDetach)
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
					go watchShellLiveness(&lastRead, stop, func() { signal(shellLostTransport) })
				}
				select {
				case pong <- struct{}{}:
				default:
				}
			}
		}
	}()
	return lost, halt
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
// grace period. Only shellProc.finish calls this, under its mutex, so a pid is
// never signalled after cmd.Wait freed it.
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
