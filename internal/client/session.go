package client

import (
	"io"
	"net"
	"time"

	"vpscontroller/internal/protocol"
)

// handshakeTimeout bounds the whole opening exchange — challenge, Hello,
// and ack — on every session (spec §6.3). A silent server on an
// established connection must fail the attempt, never hang the command.
const handshakeTimeout = 10 * time.Second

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

// WriteJSON writes a structured frame for this session.
func (s *Session) WriteJSON(t protocol.Type, v any) error {
	return s.fw.JSON(t, v)
}

// WriteFrame writes a raw-payload frame for this session.
func (s *Session) WriteFrame(t protocol.Type, payload []byte) error {
	return s.fw.Write(t, payload)
}
