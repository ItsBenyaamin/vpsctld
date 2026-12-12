package client

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/server/tunnel"
)

// shortOpenWindow lowers the caller-level opening bound for one test.
func shortOpenWindow(t *testing.T, d time.Duration) {
	t.Helper()
	old := openWindow
	openWindow = d
	t.Cleanup(func() { openWindow = old })
}

// stalledConn accepts writes but never delivers a byte until it is closed —
// a transport that ignores per-call deadlines.
type stalledConn struct {
	closed chan struct{}
	once   sync.Once
}

func newStalledConn() *stalledConn { return &stalledConn{closed: make(chan struct{})} }

func (c *stalledConn) Read([]byte) (int, error)    { <-c.closed; return 0, io.ErrClosedPipe }
func (c *stalledConn) Write(p []byte) (int, error) { return len(p), nil }

func (c *stalledConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// A leg that accepts the connection and then never sends the challenge must
// fail as a timeout — not hold the failover walk (and the shell's terminal)
// forever. The stalled connection is closed so its blocked read returns.
func TestOpenSessionBoundsSilentTransport(t *testing.T) {
	shortOpenWindow(t, 50*time.Millisecond)
	c := newStalledConn()

	start := time.Now()
	_, err := openSession(c, make([]byte, 32), protocol.Hello{Session: "shell"})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("openSession succeeded on a silent transport")
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("err = %v, want os.ErrDeadlineExceeded", err)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("err = %v, want a net.Error timeout", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("took %s, want ≈50ms", elapsed)
	}
	select {
	case <-c.closed:
	default:
		t.Fatal("stalled connection was not closed on timeout")
	}
}

// A transport that answers normally is unaffected by the bound.
func TestOpenSessionCompletesHandshake(t *testing.T) {
	shortOpenWindow(t, 2*time.Second)
	cli, srv := net.Pipe()
	defer cli.Close()

	go func() {
		defer srv.Close()
		op := scriptHandshake(t, srv)
		if err := protocol.WriteJSON(srv, protocol.TypeAck, protocol.Ack{OpID: op}); err != nil {
			t.Errorf("ack: %v", err)
		}
	}()

	s, err := openSession(cli, make([]byte, 32), protocol.Hello{Session: "run", Cmd: "true"})
	if err != nil {
		t.Fatalf("openSession: %v", err)
	}
	s.Clear()
}

// fakeTunnelStream blocks RecvMsg/SendMsg until the stream context is
// cancelled — exactly how gRPC reacts to a cancelled session, and the only
// way a blocked read can be interrupted.
type fakeTunnelStream struct {
	tunnel.Tunnel_SessionClient
	ctx       context.Context
	chunks    chan []byte
	blockSend bool
	sends     atomic.Int32
}

func (f *fakeTunnelStream) RecvMsg(m any) error {
	select {
	case <-f.ctx.Done():
		return f.ctx.Err()
	case data, ok := <-f.chunks:
		if !ok {
			return io.EOF
		}
		if ch, ok := m.(*tunnel.Chunk); ok {
			ch.Data = data
		}
		return nil
	}
}

func (f *fakeTunnelStream) SendMsg(any) error {
	f.sends.Add(1)
	if !f.blockSend {
		return nil
	}
	<-f.ctx.Done()
	return f.ctx.Err()
}

func (f *fakeTunnelStream) CloseSend() error { return nil }

func newFakeGRPCConn(t *testing.T) (*grpcClientConn, *fakeTunnelStream) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	fs := &fakeTunnelStream{ctx: ctx}
	g := &grpcClientConn{stream: fs, cancel: cancel}
	t.Cleanup(func() { _ = g.Close() })
	return g, fs
}

// The gRPC conn used to drop deadlines, so a session that never got its
// challenge hung forever. A fired deadline must interrupt the blocked RecvMsg
// and surface as a net.Conn timeout.
func TestGRPCConnDeadlineInterruptsRead(t *testing.T) {
	g, _ := newFakeGRPCConn(t)

	if err := g.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	_, err := g.Read(make([]byte, 8))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read err = %v, want os.ErrDeadlineExceeded", err)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Read err = %v, want a net.Error timeout", err)
	}
}

// Clearing the deadline before it fires (the session's Clear after the Ack)
// must cancel the timer, not the stream.
func TestGRPCConnDeadlineCleared(t *testing.T) {
	g, fs := newFakeGRPCConn(t)
	fs.chunks = make(chan []byte, 1)

	_ = g.SetDeadline(time.Now().Add(50 * time.Millisecond))
	_ = g.SetDeadline(time.Time{})
	time.Sleep(100 * time.Millisecond) // past the original deadline

	fs.chunks <- []byte("hi")
	buf := make([]byte, 8)
	n, err := g.Read(buf)
	if err != nil {
		t.Fatalf("Read after clear: %v", err)
	}
	if got := string(buf[:n]); got != "hi" {
		t.Fatalf("Read = %q, want %q", got, "hi")
	}
}

// Writes are bound by the same deadline.
func TestGRPCConnDeadlineInterruptsWrite(t *testing.T) {
	g, fs := newFakeGRPCConn(t)
	fs.blockSend = true

	if err := g.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	n, err := g.Write([]byte("x"))
	if n != 0 {
		t.Fatalf("Write n = %d, want 0", n)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Write err = %v, want os.ErrDeadlineExceeded", err)
	}
}

// After a write-deadline expiry the abandoned SendMsg goroutine may still
// be outstanding: the conn is poisoned, so neither a zero clear nor a
// future deadline resurrects writes, later Writes fail fast, and no second
// SendMsg is ever started (N2).
func TestGRPCConnWritePoisonedAfterTimeout(t *testing.T) {
	g, fs := newFakeGRPCConn(t)
	fs.blockSend = true

	_ = g.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := g.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("first Write err = %v, want os.ErrDeadlineExceeded", err)
	}
	// Wait until the (single) SendMsg goroutine has actually entered.
	deadline := time.Now().Add(2 * time.Second)
	for fs.sends.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("sends = %d, want 1 SendMsg in flight", fs.sends.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}

	for _, clear := range []time.Time{time.Time{}, time.Now().Add(time.Hour)} {
		_ = g.SetWriteDeadline(clear)
		start := time.Now()
		_, err := g.Write([]byte("y"))
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write after poison (deadline %v) err = %v, want os.ErrDeadlineExceeded", clear, err)
		}
		if d := time.Since(start); d > 500*time.Millisecond {
			t.Fatalf("poisoned Write took %v, want fail-fast", d)
		}
		if n := fs.sends.Load(); n != 1 {
			t.Fatalf("sends = %d after poisoned Write, want still 1 (no second SendMsg)", n)
		}
	}
}

// Ordinary stream failures must not be dressed up as timeouts.
func TestGRPCConnEOFIsNotATimeout(t *testing.T) {
	g, fs := newFakeGRPCConn(t)
	fs.chunks = make(chan []byte)
	close(fs.chunks)

	if _, err := g.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("Read err = %v, want io.EOF", err)
	}
}
