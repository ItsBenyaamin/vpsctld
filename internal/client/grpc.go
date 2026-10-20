package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"

	"vpscontroller/internal/server/tunnel"
	"vpscontroller/internal/vault"
)

const grpcChunk = 16 << 10 // Write = Send ≤16 KiB (plan T12)

// DialGRPC opens the gRPC branch of the mux (spec §5.5): TLS to the mux port
// with the HTTP/2 preface as classifier. Identity is pre-checked with one
// plain tls.Dial because grpc folds handshake errors into opaque strings —
// this keeps ErrServerIdentity detection (spec §7, never retried) identical
// to Dial.
func DialGRPC(ctx context.Context, p vault.Profile) (net.Conn, error) {
	cert, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
	if err != nil {
		return nil, fmt.Errorf("device keypair: %w", err)
	}
	cfg, err := clientTLSConfig(dialServerName(p, p.DialHost()), p.ServerVerifyCA, &cert, isDomainDial(p, p.DialHost()))
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(v4Addr(p.DialHost()), strconv.Itoa(dialPort(p, p.DialHost())))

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
	stream, err := tunnel.NewTunnelClient(cc).Session(ctx)
	if err != nil {
		_ = cc.Close()
		return nil, err
	}
	return &grpcClientConn{stream: stream, cc: cc}, nil
}

// grpcClientConn adapts the client side of the Tunnel.Session stream to
// net.Conn: Read reassembles across Chunk messages, Write chunks into ≤16 KiB
// Sends.
type grpcClientConn struct {
	stream tunnel.Tunnel_SessionClient
	cc     *grpc.ClientConn
	buf    []byte
}

func (g *grpcClientConn) Read(p []byte) (int, error) {
	for len(g.buf) == 0 {
		var ch tunnel.Chunk
		if err := g.stream.RecvMsg(&ch); err != nil {
			return 0, err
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
		if n > grpcChunk {
			n = grpcChunk
		}
		if err := g.stream.SendMsg(&tunnel.Chunk{Data: p[:n]}); err != nil {
			return written - len(p), err
		}
		p = p[n:]
	}
	return written, nil
}

func (g *grpcClientConn) Close() error {
	_ = g.stream.CloseSend()
	return g.cc.Close()
}

// ponytail: no-op deadlines — the session context (DialGRPC caller's ctx)
// bounds every read; grpc owns its transport connection.
func (g *grpcClientConn) SetDeadline(time.Time) error      { return nil }
func (g *grpcClientConn) SetReadDeadline(time.Time) error  { return nil }
func (g *grpcClientConn) SetWriteDeadline(time.Time) error { return nil }

func (g *grpcClientConn) LocalAddr() net.Addr  { return grpcAddr("local") }
func (g *grpcClientConn) RemoteAddr() net.Addr { return grpcAddr("mux") }

type grpcAddr string

func (a grpcAddr) Network() string { return "grpc" }
func (a grpcAddr) String() string  { return string(a) }
