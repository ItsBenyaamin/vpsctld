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
	rw, err := Dial(ctx, p)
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
	if conn, ok := rw.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if err := fw.JSON(protocol.TypeHello, protocol.Hello{
		Session: "run", OpID: op, Ts: time.Now().Unix(), Cmd: cmd,
	}); err != nil {
		return 0, err
	}
	typ, payload, err := protocol.ReadFrame(rw)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return 0, err
		}
		return 0, fmt.Errorf("waiting for server: %w", err)
	}
	switch typ {
	case protocol.TypeAck:
		// execution imminent — clear the deadline; the server enforces idle.
		if conn, ok := rw.(net.Conn); ok {
			_ = conn.SetDeadline(time.Time{})
		}
	case protocol.TypeError:
		return 0, mapWireError(payload)
	default:
		return 0, fmt.Errorf("expected ack from server, got frame type 0x%02x", typ)
	}

	filter := &oscFilter{}
	for {
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			// Command was acknowledged but the connection died mid-execution:
			// partial output + this distinct message, exit 5 (spec §7).
			return 5, errors.New("connection lost (command was executed)")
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
