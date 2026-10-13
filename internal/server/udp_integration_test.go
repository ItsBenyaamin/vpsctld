package server

import (
	"bytes"
	"crypto/ecdh"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/client"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// udpTestConn adapts the UDP stream to net.Conn so the shared frame-test
// helpers (deadlines are no-ops — the session has none; reads are bounded
// by the server's handshake/idle timers and the test ctx).
type udpTestConn struct {
	io.ReadWriteCloser
}

func (c *udpTestConn) SetDeadline(time.Time) error      { return nil }
func (c *udpTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *udpTestConn) SetWriteDeadline(time.Time) error { return nil }
func (c *udpTestConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *udpTestConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }

// startUDP brings up the mux fixture plus the UDP socket on an ephemeral
// port, returning the fixture and the UDP port.
func startUDP(t *testing.T) (*muxFixture, int) {
	t.Helper()
	f := startMux(t)
	pc, err := f.core.ListenUDP(testCtx(t), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return f, pc.LocalAddr().(*net.UDPAddr).Port
}

func udpProfile(f *muxFixture, name string, port int) vault.Profile {
	p := f.enroll(name)
	p.DialProto = "udp"
	p.UDPPort = port
	return p
}

// udpSession dials UDP and performs the handshake-HMAC presentation (the
// UDP transport has no server challenge — spec §5.8), returning a conn the
// shared helpers can drive.
func udpSession(t *testing.T, f *muxFixture, p vault.Profile) net.Conn {
	t.Helper()
	rw, err := client.DialUDP(testCtx(t), p)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	t.Cleanup(func() { _ = rw.Close() })
	b, ok := rw.(interface{ HandshakeHash() []byte })
	if !ok {
		t.Fatal("udp stream missing HandshakeHash")
	}
	if err := protocol.WriteFrame(rw, protocol.TypeResponse,
		auth.Response(f.verifier, b.HandshakeHash())); err != nil {
		t.Fatalf("handshake response: %v", err)
	}
	return &udpTestConn{ReadWriteCloser: rw}
}

// Plan T14: run + shell through the full UDP stack.
func TestUDPRunAndShell(t *testing.T) {
	f, port := startUDP(t)
	p := udpProfile(f, "laptop", port)

	var out bytes.Buffer
	code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo udp-ok", &out)
	if err != nil {
		t.Fatalf("RunOnce udp: %v", err)
	}
	if code != 0 || out.String() != "udp-ok\n" {
		t.Fatalf("code=%d stdout=%q", code, out.String())
	}

	conn := udpSession(t, f, p)
	hello(t, conn, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, conn); typ != protocol.TypeAck {
		t.Fatalf("frame %#02x, want Ack", byte(typ))
	}
	writeStdin(t, conn, "echo shell-udp\nexit\n")
	code, stdout, wireErr := wsPump(t, conn)
	if code != 0 || wireErr != "" || !strings.Contains(string(stdout), "shell-udp") {
		t.Fatalf("code=%d wireErr=%q stdout=%q", code, wireErr, stdout)
	}
}

// Plan T14: a wrong verifier never reaches execution — stable client error.
func TestUDPWrongVerifierRejected(t *testing.T) {
	f, port := startUDP(t)
	p := udpProfile(f, "laptop", port)

	_, err := client.RunOnce(testCtx(t), p, bytes.Repeat([]byte{0x00}, 32), "echo nope", io.Discard)
	if err == nil || !strings.Contains(err.Error(), "authentication rejected by server") {
		t.Fatalf("err = %v, want authentication rejected", err)
	}
}

// Plan T14: a captured msg1 replayed to the server establishes nothing —
// no execution, and the legit flow still works right after.
func TestUDPHandshakeReplay(t *testing.T) {
	f, port := startUDP(t)
	p := udpProfile(f, "laptop", port)

	// capture msg1 exactly as a client builds it
	k, err := ecdh.X25519().NewPrivateKey(p.NoiseClientPriv)
	if err != nil {
		t.Fatal(err)
	}
	static := &noise.DHKey{Private: k.Bytes(), Public: k.PublicKey().Bytes()}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)
	msg1, _, err := noiseconn.HandshakeDatagramClient(static, serverPub)
	if err != nil {
		t.Fatal(err)
	}

	sock, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	remote, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sock.WriteTo(msg1, remote); err != nil {
		t.Fatal(err)
	}
	// the server answers msg2 (nothing amplification-sized precedes it)
	buf := make([]byte, 2048)
	_ = sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := sock.ReadFrom(buf); err != nil {
		t.Fatalf("expected msg2 reply: %v", err)
	}
	// replay the identical msg1: answered or not, no session is usable
	if _, err := sock.WriteTo(msg1, remote); err != nil {
		t.Fatal(err)
	}

	marker := filepath.Join(t.TempDir(), "marker")
	var out bytes.Buffer
	if _, err := client.RunOnce(testCtx(t), p, f.verifier, "echo once >> "+marker, &out); err != nil {
		t.Fatalf("legit RunOnce: %v", err)
	}
	if n := countLines(t, marker); n != 1 {
		t.Fatalf("marker lines = %d, want 1", n)
	}
}

// Plan T14 coexistence: the mux (TLS) and the UDP socket serve the same
// dataDir/verifier side by side.
func TestUDPTCPCoexistence(t *testing.T) {
	f, port := startUDP(t)

	tcp := f.enroll("laptop")
	tcp.DialProto = "tcp"
	var out bytes.Buffer
	if _, err := client.RunOnce(testCtx(t), tcp, f.verifier, "echo tcp-ok", &out); err != nil {
		t.Fatalf("tcp RunOnce: %v", err)
	}
	if out.String() != "tcp-ok\n" {
		t.Fatalf("tcp stdout = %q", out.String())
	}

	udp := udpProfile(f, "desktop", port)
	out.Reset()
	if _, err := client.RunOnce(testCtx(t), udp, f.verifier, "echo udp-ok", &out); err != nil {
		t.Fatalf("udp RunOnce: %v", err)
	}
	if out.String() != "udp-ok\n" {
		t.Fatalf("udp stdout = %q", out.String())
	}
}
