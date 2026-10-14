package tui

import (
	"bytes"
	"io"

	"vpscontroller/internal/client"
)

// maxEntry caps one REPL entry's output. When exceeded the oldest half is
// dropped — enough for scrollback and the vault record, without unbounded
// growth on a noisy command.
const maxEntry = 256 << 10 // 256 KiB

// transcriptRecorder is one REPL entry's output sink: stdout bytes only
// (fed exclusively from conn→local output), filtered through
// client.NewTUIFilter — OSC stripped for replay safety (spec §4.14),
// non-SGR CSI and \r dropped so the pane renders line-based text.
type transcriptRecorder struct {
	buf bytes.Buffer
	f   func([]byte) []byte
}

func newTranscriptRecorder() *transcriptRecorder {
	return &transcriptRecorder{f: client.NewTUIFilter()}
}

func (r *transcriptRecorder) Write(p []byte) (int, error) {
	n, err := r.buf.Write(r.f(p))
	if r.buf.Len() > maxEntry {
		// Drop the oldest half — keeps the tail for scrollback.
		keep := r.buf.Bytes()[maxEntry/2:]
		r.buf.Reset()
		r.buf.Write(keep)
	}
	return n, err
}

func (r *transcriptRecorder) Bytes() []byte { return r.buf.Bytes() }

var _ io.Writer = (*transcriptRecorder)(nil)
