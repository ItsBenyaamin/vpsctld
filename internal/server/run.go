package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"

	"vpscontroller/internal/protocol"
)

// maxStdoutChunk is the Stdout frame payload cap (spec §5.6).
const maxStdoutChunk = 32 << 10

// run executes a command with stdout+stderr merged into Stdout frames.
// Every response frame is recorded for §5.9 replay, and exactly one TypeExit
// is written — even when the command cannot start (spec §5.7).
func (c *Core) run(ctx context.Context, fw *frameWriter, entry *opEntry, h protocol.Hello) error {
	cmd := exec.CommandContext(ctx, "/bin/bash", "-c", h.Cmd)
	// ssh parity: remote commands inherit the client's TERM (colors).
	if h.Term != "" {
		cmd.Env = append(os.Environ(), "TERM="+h.Term)
	}
	sink := &frameSink{fw: fw, entry: entry}
	cmd.Stdout = sink
	cmd.Stderr = sink // identical writer → os/exec serializes both streams
	if err := cmd.Start(); err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot start command"})
		return writeExit(fw, entry, 127)
	}
	code := 0
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
			if code < 0 {
				code = 137 // killed by signal — 128 + SIGKILL convention
			}
		} else {
			code = 127
		}
	}
	return writeExit(fw, entry, code)
}

// frameSink turns command output into Stdout frames, writing each frame to
// the wire and recording the exact same bytes for replay. Writes are
// serialized by the frameWriter's mutex.
type frameSink struct {
	fw    *frameWriter
	entry *opEntry
}

func (s *frameSink) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxStdoutChunk {
			chunk = p[:maxStdoutChunk]
		}
		b, err := protocol.EncodeFrame(protocol.TypeStdout, chunk)
		if err != nil {
			return 0, err
		}
		if err := s.fw.raw(b); err != nil {
			return 0, err
		}
		s.entry.record(b)
		p = p[len(chunk):]
	}
	return total, nil
}

// writeExit writes the single TypeExit frame for a session, recording it for
// replay when an op entry owns the session (enroll passes nil — it is not
// deduplicated).
func writeExit(fw *frameWriter, entry *opEntry, code int) error {
	payload, err := json.Marshal(protocol.ExitMsg{Code: code})
	if err != nil {
		return err
	}
	b, err := protocol.EncodeFrame(protocol.TypeExit, payload)
	if err != nil {
		return err
	}
	if err := fw.raw(b); err != nil {
		return err
	}
	if entry != nil {
		entry.record(b)
	}
	return nil
}
