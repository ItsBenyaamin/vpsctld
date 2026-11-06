package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/server/tunnel"
	"vpscontroller/internal/vault"
)

// DialGRPC opens the gRPC branch of the mux (spec §5.5): TLS to the mux port
// with the HTTP/2 preface as classifier. Identity is pre-checked with one
// plain tls.Dial because grpc folds handshake errors into opaque strings —
// this keeps ErrServerIdentity detection (spec §7, never retried) identical
// to Dial.
func DialGRPC(ctx context.Context, p vault.Profile) (net.Conn, error) {
	if err := ValidateProfileDial(p); err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
	if err != nil {
		return nil, fmt.Errorf("device keypair: %w", err)
	}
	lg := dialHostLeg(p)
	cfg, err := clientTLSConfig(lg.ServerName, p.ServerVerifyCA, &cert, lg.TrustSystem)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(v4Addr(lg.Addr), strconv.Itoa(lg.Port))

	d := tls.Dialer{Config: cfg}
	// One bounded window (probe dial + READY wait) so a dead path fails over;
	// the tunnel STREAM below rides the caller's ctx — it may run for hours.
	dctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	tc, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		if isIdentityError(err) {
			return nil, wrapDialIdentity(p, err)
		}
		return nil, err
	}
	_ = tc.Close()

	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		return nil, err
	}
	cc.Connect()
	for {
		st := cc.GetState()
		if st == connectivity.Ready {
			break
		}
		if st == connectivity.Shutdown {
			_ = cc.Close()
			return nil, errors.New("grpc connection shut down")
		}
		if !cc.WaitForStateChange(dctx, st) {
			_ = cc.Close()
			return nil, dctx.Err()
		}
	}
	// The stream outlives this call, so it gets its own cancelable context:
	// deadlines and Close must be able to interrupt a blocked RecvMsg.
	sctx, scancel := context.WithCancel(ctx)
	stream, err := tunnel.NewTunnelClient(cc).Session(sctx)
	if err != nil {
		scancel()
		_ = cc.Close()
		return nil, err
	}
	return &grpcClientConn{stream: stream, cc: cc, cancel: scancel}, nil
}

// grpcClientConn adapts the client side of the Tunnel.Session stream to
// net.Conn: Read reassembles across Chunk messages, Write chunks into ≤16 KiB
// Sends.
//
// Deadlines are real. A blocked RecvMsg cannot be interrupted except by
// cancelling the stream, and a cancelled gRPC stream cannot be revived, so an
// expired deadline kills the stream and marks it expired; subsequent I/O
// reports os.ErrDeadlineExceeded. That matches how the client uses deadlines:
// they guard the opening exchange, and a timeout there always abandons the
// connection.
type grpcClientConn struct {
	stream tunnel.Tunnel_SessionClient
	cc     *grpc.ClientConn
	cancel context.CancelFunc

	mu      sync.Mutex
	timer   *time.Timer
	expired bool
	buf     []byte
}

func (g *grpcClientConn) Read(p []byte) (int, error) {
	for len(g.buf) == 0 {
		var ch tunnel.Chunk
		if err := g.stream.RecvMsg(&ch); err != nil {
			return 0, g.ioErr(err)
		}
		g.buf = ch.Data
	}
	n := copy(p, g.buf)
	g.buf = g.buf[n:]
	return n, nil
}

func (g *grpcClientConn) Write(p []byte) (int, error) {
	written := len(p)
	for len(p) > 0 {
		n := len(p)
		if n > protocol.GRPCChunkSize {
			n = protocol.GRPCChunkSize
		}
		if err := g.stream.SendMsg(&tunnel.Chunk{Data: p[:n]}); err != nil {
			return written - len(p), g.ioErr(err)
		}
		p = p[n:]
	}
	return written, nil
}

func (g *grpcClientConn) Close() error {
	g.mu.Lock()
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	g.mu.Unlock()
	g.cancel() // unblock a RecvMsg waiting on another goroutine
	_ = g.stream.CloseSend()
	if g.cc == nil {
		return nil
	}
	return g.cc.Close()
}

func (g *grpcClientConn) SetDeadline(t time.Time) error      { return g.arm(t) }
func (g *grpcClientConn) SetReadDeadline(t time.Time) error  { return g.arm(t) }
func (g *grpcClientConn) SetWriteDeadline(t time.Time) error { return g.arm(t) }

// arm (re)sets the single deadline timer. Zero clears it, as net.Conn
// specifies. An already-expired stream stays expired: the cancel that made
// the blocked call return is irreversible.
func (g *grpcClientConn) arm(t time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	if t.IsZero() || g.expired {
		return nil
	}
	if d := time.Until(t); d > 0 {
		g.timer = time.AfterFunc(d, func() {
			g.mu.Lock()
			g.timer = nil
			g.expireLocked()
			g.mu.Unlock()
		})
		return nil
	}
	g.expireLocked()
	return nil
}

func (g *grpcClientConn) expireLocked() {
	if g.expired {
		return
	}
	g.expired = true
	g.cancel()
}

// ioErr maps a stream failure after a deadline fired onto net.Conn's timeout
// shape, keeping the gRPC cause visible.
func (g *grpcClientConn) ioErr(err error) error {
	g.mu.Lock()
	expired := g.expired
	g.mu.Unlock()
	if !expired {
		return err
	}
	return &errOpenTimeout{cause: err}
}

func (g *grpcClientConn) LocalAddr() net.Addr  { return grpcAddr("local") }
func (g *grpcClientConn) RemoteAddr() net.Addr { return grpcAddr("mux") }

type grpcAddr string

func (a grpcAddr) Network() string { return "grpc" }
func (a grpcAddr) String() string  { return string(a) }
