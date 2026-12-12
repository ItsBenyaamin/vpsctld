package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"

	"vpscontroller/internal/client/browsertls"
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
	// Pinned CA only (S1): gRPC carries the session over TLS like tcp/ws;
	// never widen to system roots on the proxied domain leg.
	cfg, err := clientTLSConfig(lg.ServerName, p.ServerVerifyCA, &cert, false)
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
		if browsertls.IsIdentityError(err) {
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
// Deadlines are real, and read/write are tracked SEPARATELY (M10). A
// blocked RecvMsg cannot be interrupted except by cancelling the stream,
// and a cancelled gRPC stream cannot be revived — so a READ deadline expiry
// still cancels the stream (subsequent reads report
// os.ErrDeadlineExceeded; that matches how the client uses read deadlines:
// they guard an exchange and a timeout there abandons the connection). A
// WRITE deadline expiry, by contrast, no longer cancels anything: it only
// marks writes expired, so reads keep working. Previously all three setters
// armed one timer, so a per-chunk boundWrite in a transfer poisoned the
// read side permanently. A blocked SendMsg is raced against the write
// expiry in Write (cancelling it would kill RecvMsg too — the same single
// stream); expiry returns a timeout to the writer while reads keep
// working, and the abandoned SendMsg goroutine exits when the transport
// moves again.
//
// Poisoning (N2): expiry permanently poisons the write side
// (writePoisoned, sticky until Close). An abandoned SendMsg may still be
// in flight on the stream after its Write returned a timeout — letting a
// later Write send a second SendMsg concurrently would interleave two
// in-flight sends on one gRPC stream (and re-arming a deadline must not
// resurrect the conn while the zombie is outstanding). So after expiry
// every Write fails fast with a timeout, SetWriteDeadline — zero-clear or
// future — does NOT clear the poison, and writeMu serializes Write calls
// so at most one SendMsg goroutine is ever outstanding. A wedged transport
// therefore fails the attempt (the caller re-dials/resumes on a fresh
// conn) instead of corrupting the stream. Reads are unaffected until
// Close. Note the pre-poison behavior change: a conn whose write deadline
// fired mid-transfer used to be reusable after the deadline was cleared;
// callers that relied on that must now treat write expiry as fatal for
// the conn (transfer paths already abandon stalled attempts and re-dial).
type grpcClientConn struct {
	stream tunnel.Tunnel_SessionClient
	cc     *grpc.ClientConn
	cancel context.CancelFunc

	mu            sync.Mutex
	writeMu       sync.Mutex // serializes Write: one SendMsg outstanding at a time
	readTimer     *time.Timer
	writeTimer    *time.Timer
	readExpired   bool
	writeExpired  bool
	writePoisoned bool // sticky after a write-deadline expiry until Close (N2)
	// writeCh is closed when the current write deadline fires; a blocked
	// SendMsg is raced against it in Write (see there).
	writeCh chan struct{}
	buf     []byte
}

func (g *grpcClientConn) Read(p []byte) (int, error) {
	for len(g.buf) == 0 {
		g.mu.Lock()
		expired := g.readExpired
		g.mu.Unlock()
		if expired {
			return 0, &errOpenTimeout{cause: os.ErrDeadlineExceeded}
		}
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
	// Single-flight: at most one SendMsg goroutine outstanding. Combined
	// with the sticky poison below, a Write that timed out can never be
	// followed by a second concurrent send on the same stream.
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	written := len(p)
	for len(p) > 0 {
		g.mu.Lock()
		writeExpired := g.writeExpired || g.writePoisoned
		writeCh := g.writeCh
		g.mu.Unlock()
		if writeExpired {
			return written - len(p), &errOpenTimeout{cause: os.ErrDeadlineExceeded}
		}
		n := len(p)
		if n > protocol.GRPCChunkSize {
			n = protocol.GRPCChunkSize
		}
		chunk := &tunnel.Chunk{Data: p[:n]}
		if writeCh == nil {
			// No write deadline armed: send inline, no goroutine.
			if err := g.stream.SendMsg(chunk); err != nil {
				return written - len(p), g.ioErr(err)
			}
		} else {
			// A write deadline is armed: race the blocking SendMsg
			// against its expiry so a wedged transport surfaces a
			// timeout WITHOUT cancelling the shared stream (which
			// would poison reads — M10). If expiry wins (the timer
			// sets writePoisoned before closing writeCh), the SendMsg
			// goroutine is abandoned on a buffered channel: it exits
			// when the transport eventually moves or the conn closes.
			// The poison plus writeMu guarantee no second SendMsg is
			// started while the zombie is outstanding. grpc marshals
			// the chunk before blocking on flow control, so the zombie
			// holds its own copy of the bytes and a caller reusing p
			// after this error cannot race it.
			done := make(chan error, 1)
			go func() { done <- g.stream.SendMsg(chunk) }()
			select {
			case err := <-done:
				if err != nil {
					return written - len(p), g.ioErr(err)
				}
			case <-writeCh:
				return written - len(p), &errOpenTimeout{cause: os.ErrDeadlineExceeded}
			}
		}
		p = p[n:]
	}
	return written, nil
}

func (g *grpcClientConn) Close() error {
	g.mu.Lock()
	if g.readTimer != nil {
		g.readTimer.Stop()
		g.readTimer = nil
	}
	if g.writeTimer != nil {
		g.writeTimer.Stop()
		g.writeTimer = nil
	}
	g.writePoisoned = true // Close is the only end to a poisoned write side
	g.mu.Unlock()
	g.cancel() // unblock a RecvMsg waiting on another goroutine
	_ = g.stream.CloseSend()
	if g.cc == nil {
		return nil
	}
	return g.cc.Close()
}

func (g *grpcClientConn) SetDeadline(t time.Time) error {
	if err := g.armRead(t); err != nil {
		return err
	}
	return g.armWrite(t)
}
func (g *grpcClientConn) SetReadDeadline(t time.Time) error  { return g.armRead(t) }
func (g *grpcClientConn) SetWriteDeadline(t time.Time) error { return g.armWrite(t) }

// armRead (re)sets the read deadline timer. Zero clears the timer (an
// already-cancelled stream stays cancelled: the cancel is irreversible).
func (g *grpcClientConn) armRead(t time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.readTimer != nil {
		g.readTimer.Stop()
		g.readTimer = nil
	}
	if t.IsZero() || g.readExpired {
		return nil
	}
	if d := time.Until(t); d > 0 {
		g.readTimer = time.AfterFunc(d, func() {
			g.mu.Lock()
			g.readTimer = nil
			g.expireReadLocked()
			g.mu.Unlock()
		})
		return nil
	}
	g.expireReadLocked()
	return nil
}

// armWrite (re)sets the write deadline timer. Unlike reads, expiry does not
// cancel the stream. Before any expiry, re-arming (a future time, or zero
// to clear) clears a superseded deadline so writes proceed (M10). After an
// expiry the conn is POISONED (N2): an abandoned SendMsg may still be in
// flight, so neither a zero clear nor a future deadline resurrects writes —
// every later Write fails fast until Close.
func (g *grpcClientConn) armWrite(t time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.writeTimer != nil {
		g.writeTimer.Stop()
		g.writeTimer = nil
	}
	if g.writePoisoned {
		return nil // sticky: only Close ends a poisoned write side
	}
	if t.IsZero() {
		g.writeExpired = false
		g.writeCh = nil
		return nil
	}
	g.writeExpired = false // re-arm: this setter supersedes the old expiry
	ch := make(chan struct{})
	g.writeCh = ch
	expire := func() {
		g.mu.Lock()
		if g.writeCh == ch { // a stale timer from before a re-arm must not fire into the new one
			g.writeTimer = nil
			g.writeExpired = true
			g.writePoisoned = true
			close(ch)
		}
		g.mu.Unlock()
	}
	if d := time.Until(t); d > 0 {
		g.writeTimer = time.AfterFunc(d, expire)
		return nil
	}
	g.writeExpired = true
	g.writePoisoned = true
	close(ch)
	return nil
}

func (g *grpcClientConn) expireReadLocked() {
	if g.readExpired {
		return
	}
	g.readExpired = true
	g.cancel()
}

// ioErr maps a stream failure after a deadline fired onto net.Conn's timeout
// shape, keeping the gRPC cause visible. A write expiry alone does not
// rewrite a failed SendMsg (it cannot be the cause — the stream was not
// cancelled), but a read expiry cancels the stream under both directions.
func (g *grpcClientConn) ioErr(err error) error {
	g.mu.Lock()
	expired := g.readExpired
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
