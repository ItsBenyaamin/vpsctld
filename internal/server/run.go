package server

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"

	"vpscontroller/internal/protocol"
)

// maxStdoutChunk is the Stdout frame payload cap (spec §5.6).
const maxStdoutChunk = 32 << 10

// exitCodeFromWait maps a cmd.Wait error to the protocol exit code: the
// process's own code, 137 when it died from a signal, 127 when it never ran.
func exitCodeFromWait(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if code := ee.ExitCode(); code >= 0 {
			return code
		}
		return 137 // killed by signal — 128 + SIGKILL convention
	}
	return 127
}

// run executes a command with stdout+stderr merged into Stdout frames.
// Every response frame is recorded for §5.9 replay, and exactly one TypeExit
// is written — even when the command cannot start (spec §5.7).
func (c *Core) run(cc connCtx) error {
	s := newSession(cc)
	// A run session never consumes stdin, so the loss watcher kills the
	// command when the client disappears (session.go).
	rctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	s.watchLoss(cancel)

	cmd := s.command(rctx, "/bin/bash", "-c", s.h.Cmd)
	sink := &frameSink{fw: s.fw, entry: s.entry}
	cmd.Stdout = sink
	cmd.Stderr = sink // identical writer → os/exec serializes both streams
	if err := cmd.Start(); err != nil {
		return s.fail("cannot start command", 127)
	}
	return writeExit(s.fw, s.entry, exitCodeFromWait(cmd.Wait()))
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
