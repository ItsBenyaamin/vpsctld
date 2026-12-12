package tui

import (
	"bytes"
	"io"

	"vpscontroller/internal/client"
)

// maxEntry caps one REPL entry's displayed output. When exceeded the
// oldest half is dropped — enough for live scrollback without unbounded
// growth on a noisy command. The sink is display-only: nothing written
// to it is ever persisted.
const maxEntry = 256 << 10 // 256 KiB

// outputSink is one REPL entry's live display sink: stdout bytes only
// (fed exclusively from conn→local output), filtered through
// client.NewTUIFilter — OSC stripped for replay safety,
// non-SGR CSI and \r dropped so the pane renders line-based text.
type outputSink struct {
	buf bytes.Buffer
	f   func([]byte) []byte
}

func newOutputSink() *outputSink {
	return &outputSink{f: client.NewTUIFilter()}
}

func (r *outputSink) Write(p []byte) (int, error) {
	n, err := r.buf.Write(r.f(p))
	if r.buf.Len() > maxEntry {
		// Drop the oldest half — keeps the tail for scrollback.
		keep := r.buf.Bytes()[maxEntry/2:]
		r.buf.Reset()
		r.buf.Write(keep)
	}
	return n, err
}

func (r *outputSink) Bytes() []byte { return r.buf.Bytes() }

var _ io.Writer = (*outputSink)(nil)
