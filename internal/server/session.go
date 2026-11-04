package server

import (
	"context"
	"io"
	"os"
	"os/exec"
	"time"

	"vpscontroller/internal/protocol"
)

// session is one admitted session, from serveAfterHello's dispatch to the
// single TypeExit. It owns the lifecycle ceremony every handler shared —
// child processes started with the client's TERM, the refusal exit,
// client-loss watching, and the read+touch pair that feeds the idle
// watchdog — so a teardown fix lands here once, not in each branch.
type session struct {
	ctx   context.Context
	fw    *frameWriter
	rw    io.ReadWriteCloser
	h     protocol.Hello
	entry *opEntry
}

// newSession bundles the per-connection pieces a session handler needs.
func newSession(cc connCtx) session {
	return session{ctx: cc.ctx, fw: cc.fw, rw: cc.rw, h: cc.h, entry: cc.entry}
}

// command builds a child process bound to ctx (killed when ctx is
// canceled) with the client's TERM in its environment — ssh parity:
// without it `clear` fails and every program drops colors. The caller
// wires Stdout/Stderr and calls Start (a run session's sink, a shell's
// PTY), so building and starting stay separate.
func (s session) command(ctx context.Context, argv ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if s.h.Term != "" {
		cmd.Env = append(os.Environ(), "TERM="+s.h.Term)
	}
	return cmd
}

// fail writes the session's refusal Error frame and its single TypeExit
// (code) — guard failures inside a session are a completed op (spec §5.7:
// handlers always write exactly one TypeExit).
func (s session) fail(msg string, code int) error {
	_ = s.fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: msg})
	return writeExit(s.fw, s.entry, code)
}

// watchLoss cancels when the client disappears: any read error means the
// peer is gone, and a ctx-bound child must not outlive the session (a lost
// client otherwise leaves a silent command running forever). Conns whose
// garbage reads are in-memory rather than a live socket — the http one-shot
// rw — report WatchLossFree and are skipped; those requests carry their own
// cancellation.
func (s session) watchLoss(cancel context.CancelFunc) {
	if c, ok := s.rw.(interface{ WatchLossFree() bool }); ok && c.WatchLossFree() {
		return
	}
	go func() {
		var b [512]byte
		for {
			if _, err := s.rw.Read(b[:]); err != nil {
				cancel()
				return
			}
		}
	}()
}

// readFrame reads one client frame and feeds the idle watchdog — every
// per-frame read site goes through here, so reading can never be mistaken
// for idleness.
func (s session) readFrame() (protocol.Type, []byte, error) {
	typ, payload, err := protocol.ReadFrame(s.rw)
	s.fw.touch()
	return typ, payload, err
}

// boundRead bounds the next read on the transport when it supports deadlines.
// Streaming handlers arm it per frame: a transfer whose client vanished must
// free the single session slot instead of sitting in Read until the idle
// close. Transports without deadlines (tests, plain wrappers) keep the old
// blocking behavior.
func (s session) boundRead(d time.Duration) {
	if c, ok := s.rw.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = c.SetReadDeadline(time.Now().Add(d))
	}
}
