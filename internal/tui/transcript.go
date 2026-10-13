package tui

import (
	"bytes"
	"io"

	"vpscontroller/internal/client"
)

// maxTranscript caps the in-memory transcript. When exceeded the oldest
// half is dropped — enough for scrollback and the vault record, without
// unbounded growth on a long-running shell.
const maxTranscript = 1 << 20 // 1 MiB

// transcriptRecorder is the sessionview transcript sink: stdout bytes only
// (fed exclusively from conn→local output), OSC 52 stripped on the way in
// for replay safety (spec §4.14).
type transcriptRecorder struct {
	buf bytes.Buffer
	f   func([]byte) []byte
}

func newTranscriptRecorder() *transcriptRecorder {
	return &transcriptRecorder{f: client.NewOSCFilter()}
}

func (r *transcriptRecorder) Write(p []byte) (int, error) {
	n, err := r.buf.Write(r.f(p))
	if r.buf.Len() > maxTranscript {
		// Drop the oldest half — keeps the tail for scrollback.
		keep := r.buf.Bytes()[maxTranscript/2:]
		r.buf.Reset()
		r.buf.Write(keep)
	}
	return n, err
}

func (r *transcriptRecorder) Bytes() []byte { return r.buf.Bytes() }

var _ io.Writer = (*transcriptRecorder)(nil)
