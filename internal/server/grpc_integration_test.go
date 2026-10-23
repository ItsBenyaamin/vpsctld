package server

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/client"
	"vpscontroller/internal/config"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// grpcSession dials the mux's gRPC branch with an enrolled device, completes
// the challenge, and returns the connection ready for Hello (plan T12).
func grpcSession(t *testing.T, f *muxFixture, p vault.Profile) net.Conn {
	t.Helper()
	conn, err := client.DialGRPC(testCtx(t), p)
	if err != nil {
		t.Fatalf("DialGRPC: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	typ, nonce := readFrameT(t, conn)
	if typ != protocol.TypeChallenge || len(nonce) != 32 {
		t.Fatalf("got frame %#02x len %d, want Challenge/32", byte(typ), len(nonce))
	}
	if err := protocol.WriteFrame(conn, protocol.TypeResponse, auth.Response(f.verifier, nonce)); err != nil {
		t.Fatalf("response: %v", err)
	}
	return conn
}

// Plan T12 test 1: run echo end-to-end over the gRPC branch. The server
// rejects any non-reserved incoming metadata — this session succeeding also
// asserts the client set none (auth is mTLS + challenge frames only).
func TestGRPCRunEcho(t *testing.T) {
	f := startMux(t)
	conn := grpcSession(t, f, f.enroll("laptop"))
	hello(t, conn, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "echo grpc-ok"})
	code, out, wireErr := wsPump(t, conn)
	if code != 0 || wireErr != "" || !strings.Contains(string(out), "grpc-ok") {
		t.Fatalf("code=%d wireErr=%q stdout=%q", code, wireErr, out)
	}
}

// Plan T12 test 2: interactive shell over the gRPC branch.
func TestGRPCShellEchoExit(t *testing.T) {
	f := startMux(t)
	conn := grpcSession(t, f, f.enroll("laptop"))
	hello(t, conn, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, conn); typ != protocol.TypeAck {
		t.Fatalf("frame %#02x, want Ack", byte(typ))
	}
	writeStdin(t, conn, "echo hi-grpc\nexit\n")
	code, out, wireErr := wsPump(t, conn)
	if code != 0 || wireErr != "" || !strings.Contains(string(out), "hi-grpc") {
		t.Fatalf("code=%d wireErr=%q stdout=%q", code, wireErr, out)
	}
}

// Plan T12 test 3: revoked device rejected with the stable wire string.
func TestGRPCRevokedDeviceRejected(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	if err := config.Modify(f.dir, func(s *config.Server) error {
		return s.Revoke("laptop")
	}); err != nil {
		t.Fatal(err)
	}
	conn := grpcSession(t, f, p)
	hello(t, conn, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "echo nope"})
	_, _, wireErr := wsPump(t, conn)
	if wireErr != "device not authorized" {
		t.Fatalf("wireErr = %q, want device not authorized", wireErr)
	}
}

// Plan T12 test 4: wrong verifier fails at the challenge (spec §7).
func TestGRPCWrongVerifierRejected(t *testing.T) {
	f := startMux(t)
	conn, err := client.DialGRPC(testCtx(t), f.enroll("laptop"))
	if err != nil {
		t.Fatalf("DialGRPC: %v", err)
	}
	defer conn.Close()
	typ, nonce := readFrameT(t, conn)
	if typ != protocol.TypeChallenge {
		t.Fatalf("frame %#02x, want Challenge", byte(typ))
	}
	wrong := make([]byte, 32)
	if err := protocol.WriteFrame(conn, protocol.TypeResponse, auth.Response(wrong, nonce)); err != nil {
		t.Fatal(err)
	}
	typ, payload := readFrameT(t, conn)
	if typ != protocol.TypeError {
		t.Fatalf("frame %#02x payload %q, want TypeError", byte(typ), payload)
	}
	var e protocol.ErrorMsg
	if err := json.Unmarshal(payload, &e); err != nil {
		t.Fatal(err)
	}
	if e.Msg != "authentication failed" {
		t.Fatalf("msg = %q, want authentication failed", e.Msg)
	}
}

// Spec §7: a foreign CA surfaces as ErrServerIdentity on the gRPC branch
// too — the identity pre-check is shared with Dial.
func TestGRPCWrongCAIsIdentityFailure(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")

	other := t.TempDir()
	if err := pki.Init(pki.InitOptions{
		DataDir: other, Host: "127.0.0.1", Port: 443,
		Passphrase: fixturePass, Out: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
	foreign, err := pki.ReadEnrollFile(filepath.Join(other, "client.enroll"), fixturePass)
	if err != nil {
		t.Fatal(err)
	}
	p.ServerVerifyCA = foreign.ServerVerifyCA

	_, err = client.DialGRPC(testCtx(t), p)
	if !errors.Is(err, client.ErrServerIdentity) {
		t.Fatalf("err = %v, want ErrServerIdentity", err)
	}
}
