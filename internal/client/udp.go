package client

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/vault"
)

// The UDP branch (spec §5.8, plan T14): one handshake round-trip (msg1
// retransmitted until msg2) then a reliable encrypted byte-stream — so
// run/shell frame code is reused unchanged.

const (
	udpHandshakeTries = 5
	udpHandshakeWait  = 300 * time.Millisecond
)

// ErrUDPHandshake is returned when DialUDP exhausts its retransmits —
// definitive (no point retrying the same dead port).
var ErrUDPHandshake = errors.New("udp handshake timeout")

// DialUDP presents the UDP transport as an io.ReadWriteCloser on p.UDPPort.
func DialUDP(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return nil, err
	}
	remote, err := net.ResolveUDPAddr("udp", net.JoinHostPort(v4Addr(p.DialHost()), strconv.Itoa(p.UDPPort)))
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	static, err := clientNoiseStatic(p.NoiseClientPriv)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)

	buf := make([]byte, 65536)
	for try := 0; try < udpHandshakeTries; try++ {
		if err := ctx.Err(); err != nil {
			_ = pc.Close()
			return nil, err
		}
		// fresh ephemeral per attempt (msg2 loss → new handshake)
		msg1, dc, err := noiseconn.HandshakeDatagramClient(static, serverPub)
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		if _, err := pc.WriteTo(msg1, remote); err != nil {
			_ = pc.Close()
			return nil, err
		}
		deadline := time.Now().Add(udpHandshakeWait)
		for time.Now().Before(deadline) {
			_ = pc.SetReadDeadline(deadline)
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				break // timeout → retransmit msg1
			}
			if addr.String() != remote.String() {
				continue
			}
			key, err := dc.Finish(buf[:n])
			if err != nil {
				break // not msg2 / tampered → fresh attempt
			}
			return newUDPConn(pc, remote, key, dc.HandshakeHash()), nil
		}
	}
	_ = pc.Close()
	return nil, ErrUDPHandshake
}

// udpConn is the reliable stream + the socket read loop.
type udpConn struct {
	sess   *noiseconn.UDPSession
	pc     net.PacketConn
	remote net.Addr
	hash   []byte
}

func newUDPConn(pc net.PacketConn, remote net.Addr, key, hash []byte) *udpConn {
	// Clear the handshake read deadline — it would kill the read loop
	// (and with it the session) moments after connect.
	_ = pc.SetReadDeadline(time.Time{})
	u := &udpConn{pc: pc, remote: remote, hash: hash}
	sess, err := noiseconn.NewUDPSession(key, func(d []byte) error {
		_, err := pc.WriteTo(d, remote)
		return err
	})
	if err != nil {
		// key size is fixed by HandshakeDatagramClient — unreachable
		panic(err)
	}
	u.sess = sess
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return // socket closed
			}
			if addr.String() != remote.String() {
				continue
			}
			_ = sess.HandleDatagram(buf[:n])
		}
	}()
	return u
}

func (u *udpConn) Read(p []byte) (int, error)  { return u.sess.Read(p) }
func (u *udpConn) Write(p []byte) (int, error) { return u.sess.Write(p) }
func (u *udpConn) Close() error {
	_ = u.sess.Close()
	return u.pc.Close()
}

// HandshakeHash feeds doChallenge's first-frame HMAC (spec §5.8).
func (u *udpConn) HandshakeHash() []byte { return u.hash }

// dialFor opens a stream connection with the pair failover walk (no http —
// one-shot). Put/Get/RunOnce use it; DialProto pins a single transport.
func dialFor(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
	var conn io.ReadWriteCloser
	_, err := withFailover(ctx, p, dialPairs(p, p.DialProto, "", notHTTP), nil,
		func(ctx context.Context, p vault.Profile, proto string) error {
			dial, ok := protoDials[proto]
			if !ok {
				return errUnsupported(proto)
			}
			c, err := dial(ctx, p)
			if err != nil {
				return err
			}
			conn = c
			return nil
		})
	if err != nil {
		return nil, err
	}
	return conn, nil
}
