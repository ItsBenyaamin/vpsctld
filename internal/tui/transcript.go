package tui

import (
	"bytes"
	"io"

	"vpscontroller/internal/client"
)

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
	return r.buf.Write(r.f(p))
}

func (r *transcriptRecorder) Bytes() []byte { return r.buf.Bytes() }

var _ io.Writer = (*transcriptRecorder)(nil)
