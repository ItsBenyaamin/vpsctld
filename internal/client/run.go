package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// RunOnce dials, authenticates, and executes a single command (spec §5.7).
// stdout is streamed to w; the remote exit code is returned verbatim — the
// ACK handshake is bounded (10s), so a silent server is a retryable
// transport failure, not a hang (spec §6.3). verifier is the pre-derived 32B
// passphrase key (derived once at vault unlock — no Argon2 per connection).
func RunOnce(ctx context.Context, p vault.Profile, verifier []byte, cmd string, w io.Writer) (int, error) {
	rw, err := dialFor(ctx, p)
	if err != nil {
		return 0, err
	}
	defer rw.Close()
	// Bound the challenge round-trip too: a silent server on an established
	// connection must fail the attempt, not hang the command (the ACK
	// deadline below only started after the challenge before).
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	fw := protocol.NewFrameWriter(rw)
	if err := doChallenge(rw, fw, verifier); err != nil {
		return 0, err
	}
	op, err := freshOpID()
	if err != nil {
		return 0, err
	}
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if err := fw.JSON(protocol.TypeHello, protocol.Hello{
		Session: "run", OpID: op, Ts: time.Now().Unix(), Cmd: cmd, Term: termEnv(),
	}); err != nil {
		return 0, err
	}
	if err := awaitAck(rw); err != nil {
		return 0, err
	}
	// execution imminent — clear the deadline; the server enforces idle.
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Time{})
	}
	return consumeRunFrames(rw, w)
}

// awaitAck reads the first frame after Hello: Ack → nil, Error → mapped
// wire error, anything else → protocol violation (spec §5.7).
func awaitAck(r io.Reader) error {
	typ, payload, err := protocol.ReadFrame(r)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return fmt.Errorf("waiting for server: %w", err)
	}
	switch typ {
	case protocol.TypeAck:
		return nil
	case protocol.TypeError:
		return mapWireError(payload)
	default:
		return fmt.Errorf("expected ack from server, got frame type 0x%02x", typ)
	}
}

// consumeRunFrames streams stdout to w until TypeExit (returns the remote
// exit code) or a wire error — the shared run-session frame loop for every
// transport.
func consumeRunFrames(r io.Reader, w io.Writer) (int, error) {
	filter := &oscFilter{}
	for {
		typ, payload, err := protocol.ReadFrame(r)
		if err != nil {
			// Command was acknowledged but the connection died mid-execution:
			// partial output + this distinct message, exit 5 (spec §7).
			return 5, newInterrupted(err)
		}
		switch typ {
		case protocol.TypeStdout:
			if _, err := w.Write(filter.filter(payload)); err != nil {
				return 5, err
			}
		case protocol.TypeExit:
			var e protocol.ExitMsg
			if err := json.Unmarshal(payload, &e); err != nil {
				return 5, err
			}
			return e.Code, nil
		case protocol.TypeError:
			return 5, mapWireError(payload)
		}
	}
}
