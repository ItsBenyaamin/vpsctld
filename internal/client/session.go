package client

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"vpscontroller/internal/hardening"
	"vpscontroller/internal/netresolve"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/protocol"
)

// handshakeTimeout bounds the whole opening exchange — challenge, Hello,
// and ack — on every session (spec §6.3). A silent server on an
// established connection must fail the attempt, never hang the command.
const handshakeTimeout = 10 * time.Second

// openWindow is the caller-level backstop for the same exchange. SetDeadline
// covers transports that implement it, but a stream that ignores deadlines
// (or stalls before it can honor one) would otherwise block the failover walk
// forever — and, in the TUI, hold the terminal with no way out. Test-overridable.
var openWindow = handshakeTimeout

// errOpenTimeout reports a leg that accepted a connection but never finished
// the opening exchange. It unwraps to os.ErrDeadlineExceeded, so it reads as
// an ordinary timeout and stays transport-class: the walk moves on.
type errOpenTimeout struct{ cause error }

func (e *errOpenTimeout) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("opening session: %v (%v)", os.ErrDeadlineExceeded, e.cause)
	}
	return fmt.Sprintf("opening session: %v", os.ErrDeadlineExceeded)
}

func (e *errOpenTimeout) Unwrap() error   { return os.ErrDeadlineExceeded }
func (e *errOpenTimeout) Timeout() bool   { return true }
func (e *errOpenTimeout) Temporary() bool { return true }

// openSession runs the challenge, Hello and Ack under openWindow and returns
// the authenticated session. Without the bound a transport that never answers
// would hang the shell before raw mode is ever entered — the terminal would
// look connected but accept no keys and no detach. On timeout the connection
// is closed, which is what unblocks a read that ignored the handshake
// deadline; the stalled attempt's result is dropped, never used.
func openSession(rw io.ReadWriteCloser, verifier []byte, hello protocol.Hello) (*Session, error) {
	type opened struct {
		s   *Session
		err error
	}
	done := make(chan opened, 1)
	go func() {
		s, err := Open(rw, verifier, hello)
		if err == nil {
			var caps []string
			caps, err = awaitAckCaps(rw)
			if err == nil {
				err = enableHardened(rw, caps)
			}
		}
		done <- opened{s: s, err: err}
	}()
	t := time.NewTimer(openWindow)
	defer t.Stop()
	select {
	case r := <-done:
		return r.s, r.err
	case <-t.C:
		_ = rw.Close()
		return nil, &errOpenTimeout{}
	}
}

// enableHardened switches the connection to hardened AEAD framing when the
// server advertised it in the Ack and this transport can supply a channel
// binding. Both sides switch at the same point (immediately after the Ack),
// so nothing else on the wire changes.
func enableHardened(rw io.ReadWriteCloser, caps []string) error {
	if !protocol.HasCap(caps, protocol.CapHardened) {
		return nil
	}
	c, ok := rw.(*hardening.Conn)
	if !ok {
		return nil
	}
	if err := c.Enable(true, noiseconn.DefaultHardenedOptions()); err != nil {
		return fmt.Errorf("hardened framing: %w", err)
	}
	// Operator-visible proof that this session upgraded: the server log is
	// on the other machine, and a silently ignored cap looks identical to a
	// working one. VPSCTL_DEBUG=1 shows it on stderr.
	netresolve.Debugf("hardened framing %s active", protocol.CapHardened)
	return nil
}

// Session is an authenticated client session: the challenge is answered and
// the Hello is on the wire. It owns the two things every opening ceremony
// shares — the handshake deadline and the frame writer — so the session
// kinds (run, shell, put/get, renew) stay in their own files. Reading
// continues on the underlying io.ReadWriteCloser; writing goes through
// WriteJSON/WriteFrame so the deadline logic never leaks back out.
type Session struct {
	rw io.ReadWriteCloser
	nc net.Conn // nil when the transport has no per-op deadline (tests)
	fw *protocol.FrameWriter
}

// Open authenticates rw and sends the Hello (spec §5.7): it runs the HMAC
// challenge, fills the Hello's bookkeeping fields (OpID when the caller
// didn't pin one — retry paths share a fixed op_id for server dedup, spec
// §5.9 — and Ts), and writes the frame, all under one handshakeTimeout
// deadline. The caller awaits the ack on rw itself, then calls Clear before
// any streaming that outlives the window. Callers that finish inside the
// window (renew) never Clear.
func Open(rw io.ReadWriteCloser, verifier []byte, hello protocol.Hello) (*Session, error) {
	s := &Session{rw: rw, fw: protocol.NewFrameWriter(rw)}
	if nc, ok := rw.(net.Conn); ok {
		s.nc = nc
		_ = nc.SetDeadline(time.Now().Add(handshakeTimeout))
	}
	if err := doChallenge(rw, s.fw, verifier); err != nil {
		return nil, err
	}
	if hello.OpID == "" {
		op, err := freshOpID()
		if err != nil {
			return nil, err
		}
		hello.OpID = op
	}
	hello.Ts = time.Now().Unix()
	if err := s.fw.JSON(protocol.TypeHello, hello); err != nil {
		return nil, err
	}
	return s, nil
}

// Clear removes the handshake deadline: execution is imminent and the
// server enforces idle (spec §6.3).
func (s *Session) Clear() {
	if s.nc != nil {
		_ = s.nc.SetDeadline(time.Time{})
	}
}

// Hardened reports whether this session switched to hardened AEAD framing.
// It is the client-side answer to "did hf1 actually engage on this
// connection?", independent of what the server logged.
func (s *Session) Hardened() bool {
	c, ok := s.rw.(*hardening.Conn)
	return ok && c.Enabled()
}

// WriteJSON writes a structured frame for this session.
func (s *Session) WriteJSON(t protocol.Type, v any) error {
	return s.fw.JSON(t, v)
}

// WriteFrame writes a raw-payload frame for this session.
func (s *Session) WriteFrame(t protocol.Type, payload []byte) error {
	return s.fw.Write(t, payload)
}
