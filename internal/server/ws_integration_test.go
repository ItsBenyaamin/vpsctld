package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/client"
	"vpscontroller/internal/config"
	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// wsSession dials the mux's ws branch with an enrolled device, completes the
// challenge, and returns the connection ready for Hello (plan T11).
func wsSession(t *testing.T, f *muxFixture, p vault.Profile) net.Conn {
	t.Helper()
	conn, err := client.DialWS(testCtx(t), p)
	if err != nil {
		t.Fatalf("DialWS: %v", err)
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

// wsPump drains a session to completion: exit code, accumulated stdout, and
// the wire error message ("" when the session exited normally).
func wsPump(t *testing.T, conn net.Conn) (code int, stdout []byte, wireErr string) {
	t.Helper()
	for {
		typ, payload := readFrameT(t, conn)
		switch typ {
		case protocol.TypeStdout:
			stdout = append(stdout, payload...)
		case protocol.TypeExit:
			var e protocol.ExitMsg
			if err := json.Unmarshal(payload, &e); err != nil {
				t.Fatalf("exit payload: %v", err)
			}
			return e.Code, stdout, ""
		case protocol.TypeError:
			var e protocol.ErrorMsg
			if err := json.Unmarshal(payload, &e); err != nil {
				t.Fatalf("error payload: %v", err)
			}
			return -1, stdout, e.Msg
		}
	}
}

// Plan T11 test 1: run echo end-to-end over the ws branch.
func TestWSRunEcho(t *testing.T) {
	f := startMux(t)
	conn := wsSession(t, f, f.enroll("laptop"))
	hello(t, conn, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "echo ws-ok"})
	code, out, wireErr := wsPump(t, conn)
	if code != 0 || wireErr != "" || !strings.Contains(string(out), "ws-ok") {
		t.Fatalf("code=%d wireErr=%q stdout=%q", code, wireErr, out)
	}
}

// Plan T11 test 2: revoked device is rejected with the stable wire string.
func TestWSRevokedDeviceRejected(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	if err := config.Modify(f.dir, func(s *config.Server) error {
		return s.Revoke("laptop")
	}); err != nil {
		t.Fatal(err)
	}
	conn := wsSession(t, f, p)
	hello(t, conn, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "echo nope"})
	_, _, wireErr := wsPump(t, conn)
	if wireErr != "device not authorized" {
		t.Fatalf("wireErr = %q, want device not authorized", wireErr)
	}
}

// Plan T11 test 3: wrong verifier fails at the challenge with the stable
// string (spec §7) — before any Hello.
func TestWSWrongVerifierRejected(t *testing.T) {
	f := startMux(t)
	conn, err := client.DialWS(testCtx(t), f.enroll("laptop"))
	if err != nil {
		t.Fatalf("DialWS: %v", err)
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

// Plan T11 test 4: interactive shell over the ws branch — echo then exit.
func TestWSShellEchoExit(t *testing.T) {
	f := startMux(t)
	conn := wsSession(t, f, f.enroll("laptop"))
	hello(t, conn, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, conn); typ != protocol.TypeAck {
		t.Fatalf("frame %#02x, want Ack", byte(typ))
	}
	writeStdin(t, conn, "echo hi-there\nexit\n")
	code, out, wireErr := wsPump(t, conn)
	if code != 0 || wireErr != "" || !strings.Contains(string(out), "hi-there") {
		t.Fatalf("code=%d wireErr=%q stdout=%q", code, wireErr, out)
	}
}

// Plan T11 test 5: a 100 KiB stdout run plus a Hello split across two WS
// messages — both reassembly directions of the wsConn stream adapter.
func TestWSLargeFrameReassembly(t *testing.T) {
	f := startMux(t)
	conn := wsSession(t, f, f.enroll("laptop"))

	h := protocol.Hello{Session: "run", OpID: hexOpID(t), Ts: time.Now().Unix(),
		Cmd: "head -c 102400 /dev/zero"}
	payload, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := protocol.EncodeFrame(protocol.TypeHello, payload)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(frame[:len(frame)/2]); err != nil {
		t.Fatalf("write half 1: %v", err)
	}
	if _, err := conn.Write(frame[len(frame)/2:]); err != nil {
		t.Fatalf("write half 2: %v", err)
	}
	_ = conn.SetDeadline(time.Time{})

	code, out, wireErr := wsPump(t, conn)
	if code != 0 || wireErr != "" || len(out) != 102400 {
		t.Fatalf("code=%d wireErr=%q stdout len=%d, want 0//102400", code, wireErr, len(out))
	}
}

// Plan T11 test 6: upgrade gating — any Origin refused before the handshake,
// non-/ws paths neutral-404 (browsers never reach the frame protocol).
func TestWSEdgePaths(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")

	cert, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: f.tlsClientConfig(f.caPEM, &cert)}}
	base := "wss://" + net.JoinHostPort(p.Host, strconv.Itoa(p.Port))

	for _, tc := range []struct {
		name, path, origin string
		wantStatus         int
	}{
		{"origin", "/ws", "https://evil.example", http.StatusForbidden},
		{"bad path", "/nope", "", http.StatusNotFound},
	} {
		hdr := http.Header{}
		if tc.origin != "" {
			hdr.Set("Origin", tc.origin)
		}
		conn, resp, err := websocket.Dial(testCtx(t), base+tc.path,
			&websocket.DialOptions{HTTPClient: hc, HTTPHeader: hdr})
		if conn != nil {
			_ = conn.CloseNow()
		}
		if err == nil {
			t.Fatalf("%s: dial succeeded, want rejection", tc.name)
		}
		if resp == nil || resp.StatusCode != tc.wantStatus {
			t.Fatalf("%s: status %v, want %d", tc.name, resp, tc.wantStatus)
		}
	}
}

// Plan T11 test 7: interleaving — tcp session, ws session, tcp session on
// the same listener all work sequentially.
func TestWSAndTCPInterleave(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")

	var out bytes.Buffer
	if code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo tcp-a", &out); err != nil || code != 0 {
		t.Fatalf("tcp 1: code=%d err=%v", code, err)
	}
	if !strings.Contains(out.String(), "tcp-a") {
		t.Fatalf("tcp 1 stdout = %q", out.String())
	}

	conn := wsSession(t, f, p)
	hello(t, conn, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "echo ws-b"})
	code, wsOut, wireErr := wsPump(t, conn)
	if code != 0 || wireErr != "" || !strings.Contains(string(wsOut), "ws-b") {
		t.Fatalf("ws: code=%d wireErr=%q stdout=%q", code, wireErr, wsOut)
	}

	out.Reset()
	if code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo tcp-c", &out); err != nil || code != 0 {
		t.Fatalf("tcp 2: code=%d err=%v", code, err)
	}
	if !strings.Contains(out.String(), "tcp-c") {
		t.Fatalf("tcp 2 stdout = %q", out.String())
	}
}
