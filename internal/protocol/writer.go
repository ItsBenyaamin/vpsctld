package protocol

import (
	"io"
	"sync"
)

// FrameWriter serializes frame writes from multiple goroutines (a shell's
// stdin pump, resize handling, keepalives) onto one connection so frames can
// never interleave on the wire.
type FrameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewFrameWriter(w io.Writer) *FrameWriter { return &FrameWriter{w: w} }

// Write frames payload and writes it under the lock.
func (f *FrameWriter) Write(t Type, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return WriteFrame(f.w, t, payload)
}

// JSON marshals v and writes it as frame t under the lock.
func (f *FrameWriter) JSON(t Type, v any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return WriteJSON(f.w, t, v)
}
