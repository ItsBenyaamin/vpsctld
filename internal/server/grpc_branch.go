package server

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/server/tunnel"
)

// The gRPC branch behind the mux's TLS endpoint (spec §5.5, plan T12): the
// mux sniffed the HTTP/2 preface into br, so a raw http2.Server runs the
// connection and grpc.Server.ServeHTTP serves the single Tunnel.Session bidi
// stream, which wraps the frame protocol exactly like the other branches.

func init() { setBranchGRPC((*Core).handleGRPC) }

// grpcDrainGrace bounds the fallback wait for http2's stream-drained signal
// after the gRPC handler returns (see handleGRPC). The normal path is
// event-driven; this only fires when http2 never reports the stream closed
// (a peer that stopped reading), where closing anyway is the only exit.
var grpcDrainGrace = 5 * time.Second

func (c *Core) handleGRPC(ctx context.Context, conn net.Conn, br *bufio.Reader) error {
	meta := ConnMeta{NeedsChallenge: true, ClientIP: hostOf(conn.RemoteAddr().String())}
	if tc := tlsUnderlying(conn); tc != nil {
		meta = connMetaFromTLS(tc)
	}
	gs := grpc.NewServer()
	tunnel.RegisterTunnelServer(gs, &tunnelService{core: c, ctx: ctx, meta: meta, conn: conn})
	defer gs.Stop()

	var sessionDone atomic.Bool
	// M7: http2 delivers the final frames (Exit, trailers) from its
	// writeLoop goroutine after the handler returns; closing the conn here
	// raced that flush and the client saw a bare EOF instead of the frames
	// (the old fixed 100ms AfterFunc truncated them under load/-race).
	// Instead: the handler closes handlerDone when gs.ServeHTTP returns,
	// and the http2 ConnState hook — plumbed through ServeConnOpts'
	// BaseConfig — reports StateIdle once the last stream has closed,
	// which http2 only does after the END_STREAM/RST frames have been
	// written. A closer goroutine waits for that pair (plus a grace
	// fallback and ctx/ServeConn exit) before closing the conn, so the
	// flush always wins the race.
	handlerDone := make(chan struct{})
	var handlerOnce sync.Once
	streamIdle := make(chan struct{})
	var idleOnce sync.Once
	serveDone := make(chan struct{})
	defer close(serveDone)
	go func() {
		select {
		case <-handlerDone:
		case <-serveDone:
			return
		case <-ctx.Done():
			return
		}
		// GracefulShutdown on the grpc server signals its transports to
		// finish in-flight streams; give http2 its StateIdle first.
		select {
		case <-streamIdle:
		case <-serveDone:
		case <-ctx.Done():
		case <-time.After(grpcDrainGrace):
		}
		_ = conn.Close()
	}()
	// http2.Server.ServeConn is deprecated (staticcheck SA1019) but is the
	// only way to hand an already-established mux connection to h2 —
	// http.Server.Serve needs a listener.
	//nolint:staticcheck
	(&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{
		BaseConfig: &http.Server{
			ConnState: func(_ net.Conn, st http.ConnState) {
				if st != http.StateIdle {
					return
				}
				// StateIdle also fires right after the preface, before
				// any stream exists (and on every stream close): only a
				// post-handler idle means the stream drained.
				select {
				case <-handlerDone:
					idleOnce.Do(func() { close(streamIdle) })
				default:
				}
			},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// One session per mux connection (spec §5.5).
			if !sessionDone.CompareAndSwap(false, true) {
				http.Error(w, "one session per connection", http.StatusTooManyRequests)
				return
			}
			gs.ServeHTTP(w, r)
			handlerOnce.Do(func() { close(handlerDone) })
		}),
	})
	return nil
}

type tunnelService struct {
	tunnel.UnimplementedTunnelServer
	core *Core
	ctx  context.Context
	meta ConnMeta
	conn net.Conn // carries handshake deadlines into ServeConn (core.go)
}

func (s *tunnelService) Session(stream tunnel.Tunnel_SessionServer) error {
	// Auth is mTLS + challenge frames only — no client-set gRPC metadata,
	// ever (plan T12; the test asserts the client sends none). The
	// whitelist is grpc's own transport headers.
	md, _ := metadata.FromIncomingContext(stream.Context())
	for k := range md {
		switch k {
		case ":authority", "content-type", "user-agent",
			"te", "grpc-timeout", "grpc-encoding", "grpc-accept-encoding":
		default:
			return status.Error(codes.PermissionDenied, "unexpected metadata")
		}
	}
	sctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	return s.core.ServeConn(sctx, newGRPCStreamConn(stream, s.conn, cancel), s.meta)
}

// gsStream is the subset of grpc's client and server streams both wrappers
// need (plan T12: bidi Session, no metadata, frames carried in Chunk.Data).
type gsStream interface {
	Context() context.Context
	SendMsg(m any) error
	RecvMsg(m any) error
}

// grpcStreamConn adapts the bidi Chunk stream to the byte stream ServeConn
// expects: Write chunks into ≤16 KiB messages, Read reassembles across
// message boundaries. raw (server side) carries the handshake deadlines onto
// the mux TLS connection; client side has no raw conn — the session context
// bounds every read.
type grpcStreamConn struct {
	ss     gsStream
	raw    net.Conn
	cancel context.CancelFunc
	buf    []byte

	mu            sync.Mutex // guards the two deadline fields below
	readDeadline  time.Time
	writeDeadline time.Time
}

func newGRPCStreamConn(ss gsStream, raw net.Conn, cancel context.CancelFunc) *grpcStreamConn {
	return &grpcStreamConn{ss: ss, raw: raw, cancel: cancel}
}

func (g *grpcStreamConn) Read(p []byte) (int, error) {
	for len(g.buf) == 0 {
		var ch tunnel.Chunk
		if err := g.ss.RecvMsg(&ch); err != nil {
			return 0, err
		}
		g.buf = ch.Data
	}
	n := copy(p, g.buf)
	g.buf = g.buf[n:]
	return n, nil
}

func (g *grpcStreamConn) Write(p []byte) (int, error) {
	written := len(p)
	for len(p) > 0 {
		n := len(p)
		if n > protocol.GRPCChunkSize {
			n = protocol.GRPCChunkSize
		}
		if err := g.ss.SendMsg(&tunnel.Chunk{Data: p[:n]}); err != nil {
			return written - len(p), err
		}
		p = p[n:]
	}
	return written, nil
}

// Close is a no-op server side: returning from the RPC closes the stream.
// (No closeSend — the server has none.)
func (g *grpcStreamConn) Close() error { return nil }

// CloseOnIdle tears down the idle session now. Close stays a no-op so the
// final frames can flush; the idle path instead cancels the stream and drops
// the mux connection, which unblocks RecvMsg in the session loop.
func (g *grpcStreamConn) CloseOnIdle() error {
	if g.cancel != nil {
		g.cancel()
	}
	if g.raw != nil {
		return g.raw.Close()
	}
	return nil
}

// Deadlines (M10): the gRPC stream itself has no per-direction deadlines,
// and the wrapped mux TLS conn has only a single both-directions deadline,
// so true per-direction enforcement on one conn is impossible. What we can
// (and must) do is track the read and write deadlines SEPARATELY so a
// SetWriteDeadline call from boundWrite (per chunk) never moves the read
// deadline an earlier SetReadDeadline armed, and vice versa. The deadline
// applied to the raw conn is the earlier of the two non-zero deadlines
// (zero when both are clear): the transport-level backstop stays whichever
// direction expires first, while each direction's bookkeeping stays
// independent. Client side (raw == nil) remains a no-op — the DialGRPC/test
// context bounds every read there.
func (g *grpcStreamConn) SetDeadline(t time.Time) error {
	g.mu.Lock()
	g.readDeadline, g.writeDeadline = t, t
	g.mu.Unlock()
	return g.applyDeadline()
}

func (g *grpcStreamConn) SetReadDeadline(t time.Time) error {
	g.mu.Lock()
	g.readDeadline = t
	g.mu.Unlock()
	return g.applyDeadline()
}

func (g *grpcStreamConn) SetWriteDeadline(t time.Time) error {
	g.mu.Lock()
	g.writeDeadline = t
	g.mu.Unlock()
	return g.applyDeadline()
}

// applyDeadline pushes min(read, write) (ignoring zero) onto the raw
// conn. The caller does not hold g.mu.
func (g *grpcStreamConn) applyDeadline() error {
	if g.raw == nil {
		return nil
	}
	g.mu.Lock()
	d := g.readDeadline
	if !g.writeDeadline.IsZero() && (d.IsZero() || g.writeDeadline.Before(d)) {
		d = g.writeDeadline
	}
	g.mu.Unlock()
	return g.raw.SetDeadline(d)
}
