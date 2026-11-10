package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/flynn/noise"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/client"
	"vpscontroller/internal/config"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
)

// wsnDial upgrades a cleartext connection to the wsn branch and completes the
// Noise IK handshake. No Origin header — the branch requires an empty Origin
// (browsers blocked, wsn design §2).
func wsnDial(
	t *testing.T, ctx context.Context, addr string,
	clientStatic *noise.DHKey, serverPub [32]byte,
) io.ReadWriteCloser {
	t.Helper()
	wc, resp, err := websocket.Dial(ctx, "ws://"+addr+"/ws", nil)
	if err != nil {
		if resp != nil {
			t.Fatalf("wsn dial %s: %v (HTTP %d)", addr, err, resp.StatusCode)
		}
		t.Fatalf("wsn dial %s: %v", addr, err)
	}
	raw := websocket.NetConn(ctx, wc, websocket.MessageBinary)
	stream, _, err := noiseconn.ClientStream(raw, clientStatic, serverPub)
	if err != nil {
		t.Fatalf("wsn noise handshake: %v", err)
	}
	return stream
}

// wsnSession runs one challenge+Hello over an established wsn stream and
// collects the response frames until the server closes.
func wsnSession(
	t *testing.T, stream io.ReadWriteCloser, verifier []byte,
	hello protocol.Hello,
) (code int, stdout string, errMsg string) {
	t.Helper()
	typ, nonce, err := protocol.ReadFrame(stream)
	if err != nil {
		t.Fatalf("challenge frame: %v", err)
	}
	if typ != protocol.TypeChallenge || len(nonce) != 32 {
		t.Fatalf("first frame = %#02x len %d, want Challenge/32", byte(typ), len(nonce))
	}
	if err := protocol.WriteFrame(stream, protocol.TypeResponse, auth.Response(verifier, nonce)); err != nil {
		t.Fatalf("response frame: %v", err)
	}
	if hello.Session == "enroll" {
		hello.Proof = auth.EnrollProof(verifier, nonce, &hello)
	}
	if err := protocol.WriteJSON(stream, protocol.TypeHello, hello); err != nil {
		t.Fatalf("hello frame: %v", err)
	}
	code = -1
	for {
		typ, payload, err := protocol.ReadFrame(stream)
		if err != nil {
			break
		}
		switch typ {
		case protocol.TypeStdout:
			stdout += string(payload)
		case protocol.TypeExit:
			var ex protocol.ExitMsg
			if err := json.Unmarshal(payload, &ex); err == nil {
				code = ex.Code
			}
		case protocol.TypeError:
			var em protocol.ErrorMsg
			if err := json.Unmarshal(payload, &em); err == nil {
				errMsg = em.Msg
			} else {
				errMsg = string(payload)
			}
		}
	}
	return
}

// clientStaticFrom builds a Noise DHKey from a stored X25519 private key.
func clientStaticFrom(priv []byte) (*noise.DHKey, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return &noise.DHKey{Private: k.Bytes(), Public: k.PublicKey().Bytes()}, nil
}

func (f *muxFixture) serverNoisePub(t *testing.T) [32]byte {
	t.Helper()
	var pub [32]byte
	copy(pub[:], f.noiseSrv)
	return pub
}

// authorizeNoise sets the device's Noise static on its existing allowlist
// entry (M3 handshake-static — spec §5.10).
func (f *muxFixture) authorizeNoise(t *testing.T, name string, noisePub []byte) {
	t.Helper()
	if err := config.Modify(f.dir, func(s *config.Server) error {
		for i := range s.Authorized {
			if s.Authorized[i].Name == name {
				s.Authorized[i].NoisePub = noisePub
				return nil
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func helloRun(cmd string) protocol.Hello {
	var op [16]byte
	_, _ = rand.Read(op[:])
	return protocol.Hello{Session: "run", OpID: hex.EncodeToString(op[:]), Ts: time.Now().Unix(), Cmd: cmd}
}

func TestWSNRunSession(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	static, err := clientStaticFrom(p.NoiseClientPriv)
	if err != nil {
		t.Fatal(err)
	}
	f.authorizeNoise(t, "laptop", static.Public)

	ctx := testCtx(t)
	stream := wsnDial(t, ctx, f.addr, static, f.serverNoisePub(t))
	code, out, errMsg := wsnSession(t, stream, f.verifier, helloRun("echo wsn-ok"))
	if errMsg != "" {
		t.Fatalf("unexpected error: %s", errMsg)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if !strings.Contains(out, "wsn-ok") {
		t.Fatalf("stdout = %q, want wsn-ok", out)
	}
}

func TestWSNRejectsBrowserOrigin(t *testing.T) {
	f := startMux(t)
	ctx := testCtx(t)
	d := websocket.DialOptions{HTTPHeader: http.Header{"Origin": []string{"http://evil.example"}}}
	_, resp, err := websocket.Dial(ctx, "ws://"+f.addr+"/ws", &d)
	if err == nil {
		t.Fatal("dial with Origin succeeded, want 403")
	}
	if resp == nil || resp.StatusCode != 403 {
		t.Fatalf("resp = %v, want HTTP 403", resp)
	}
}

func TestWSNWrongPassphraseRejected(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	static, err := clientStaticFrom(p.NoiseClientPriv)
	if err != nil {
		t.Fatal(err)
	}
	f.authorizeNoise(t, "laptop", static.Public)

	ctx := testCtx(t)
	stream := wsnDial(t, ctx, f.addr, static, f.serverNoisePub(t))
	wrong := bytes.Repeat([]byte{0xAA}, 32)
	_, _, errMsg := wsnSession(t, stream, wrong, helloRun("echo nope"))
	if errMsg != "authentication failed" {
		t.Fatalf("error = %q, want authentication failed", errMsg)
	}
}

func TestWSNUnknownStaticRejected(t *testing.T) {
	f := startMux(t)
	// Fresh static: pass the challenge (it gates everything) but never
	// authorized on the server.
	fresh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	static := &noise.DHKey{Private: fresh.Bytes(), Public: fresh.PublicKey().Bytes()}
	ctx := testCtx(t)
	stream := wsnDial(t, ctx, f.addr, static, f.serverNoisePub(t))
	_, _, errMsg := wsnSession(t, stream, f.verifier, helloRun("echo nope"))
	if errMsg != "device not authorized" {
		t.Fatalf("error = %q, want device not authorized", errMsg)
	}
}

func TestWSNEnrollWorks(t *testing.T) {
	f := startMux(t)
	_, devPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	noiseKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "bootstrap-wsn"},
	}, devPriv)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	static := &noise.DHKey{Private: noiseKey.Bytes(), Public: noiseKey.PublicKey().Bytes()}

	ctx := testCtx(t)
	stream := wsnDial(t, ctx, f.addr, static, f.serverNoisePub(t))
	// enroll bypasses the identity gate, so an unauthorized static is fine.
	h := helloRun("") // mint op/ts
	h.Session = "enroll"
	h.Cmd = ""
	h.CSR = csrPEM
	h.NoisePub = static.Public
	h.DeviceName = "bootstrap-wsn"
	_, _, errMsg := wsnSession(t, stream, f.verifier, h)
	if errMsg != "" {
		t.Fatalf("enroll error: %s", errMsg)
	}
}

// TestDialWSNRoundTrip exercises the real client transport against the real
// server branch: DialWSN → challenge → run → stdout (wsn design §6).
func TestDialWSNRoundTrip(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	static, err := clientStaticFrom(p.NoiseClientPriv)
	if err != nil {
		t.Fatal(err)
	}
	f.authorizeNoise(t, "laptop", static.Public)
	p.DialProto = "wsn"
	var out bytes.Buffer
	code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo wsn-round-trip", &out)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if code != 0 || !strings.Contains(out.String(), "wsn-round-trip") {
		t.Fatalf("code=%d out=%q", code, out.String())
	}
}

// selfSignedLeaf is a throwaway TLS identity — models a TLS-terminating
// proxy's own cert (not our CA).
func selfSignedLeaf(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"proxy.test"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// startSnifferFront models a TLS-terminating proxy (Cloudflare / nginx
// proxy_pass, wsn design §5): one port; first byte 0x16 → terminate TLS with
// a self-signed cert then pipe cleartext to the app; anything else → pipe
// cleartext as-is. The front never parses HTTP — it is a byte hose.
func startSnifferFront(t *testing.T, appAddr string) (string, func()) {
	t.Helper()
	cert := selfSignedLeaf(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				b, _ := br.Peek(1)
				var front net.Conn = &bufConn{Conn: c, r: br}
				if len(b) == 1 && b[0] == 0x16 {
					front = tls.Server(front, &tls.Config{Certificates: []tls.Certificate{cert}})
				}
				up, err := net.Dial("tcp", appAddr)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, front) }()
				_, _ = io.Copy(front, up)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestEnrollFallsBackToWSNOnDomainIdentity(t *testing.T) {
	// Legacy deployment shape: no TLS front for our identity, so the wsn
	// fallback is the cleartext carriage. The default now suppresses it.
	client.SetPolicy(client.Policy{AllowCleartext: true})
	t.Cleanup(func() { client.SetPolicy(client.Policy{}) })

	f := startMux(t)
	frontAddr, closeFront := startSnifferFront(t, f.addr)
	defer closeFront()
	frontHost, frontPortStr, err := net.SplitHostPort(frontAddr)
	if err != nil {
		t.Fatal(err)
	}
	frontPort, _ := strconv.Atoi(frontPortStr)

	// Domain-only profile shape: Host set, no IP — the dial rule that
	// classifies an identity failure as "on the domain".
	e := &pki.EnrollFile{
		Host: frontHost, Port: frontPort,
		ServerNoisePub: f.noiseSrv, ServerVerifyCA: f.caPEM, Salt: f.salt,
	}
	_, devPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	noiseKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "enroll-wsn"},
	}, devPriv)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	certPEM, err := client.Enroll(testCtx(t), client.EnrollOptions{
		Enroll: e, Verifier: f.verifier, DeviceName: "enroll-wsn", CSR: csrPEM, NoisePriv: noiseKey.Bytes(),
	})
	if err != nil {
		t.Fatalf("Enroll via sniffer front: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("enrolled cert not PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatalf("enrolled cert not parseable: %v", err)
	}
}

// TestEnrollFallsBackToWSNWhenBothTerminate: the terminator fronts EVERY
// address (Host + IP both dial the front, both TLS dials present a foreign
// cert). connect=domain must still enroll — the walk surfaces the Domain
// flavour after the IP leg fails, and Enroll falls back to wsn.
// connect=ip stays terminal (locked posture: an ip-pinned dial never
// continues past an identity failure).
func TestEnrollFallsBackToWSNWhenBothTerminate(t *testing.T) {
	// The wsn fallback through this front is the cleartext carriage; the
	// hardened default requires an explicit opt-in.
	client.SetPolicy(client.Policy{AllowCleartext: true})
	t.Cleanup(func() { client.SetPolicy(client.Policy{}) })

	f := startMux(t)
	frontAddr, closeFront := startSnifferFront(t, f.addr)
	defer closeFront()
	_, frontPortStr, err := net.SplitHostPort(frontAddr)
	if err != nil {
		t.Fatal(err)
	}
	frontPort, _ := strconv.Atoi(frontPortStr)

	newCSR := func(t *testing.T, cn string) ([]byte, []byte) {
		t.Helper()
		_, devPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		noiseKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: cn},
		}, devPriv)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), noiseKey.Bytes()
	}

	// Both names route to the same front port: every TLS dial fails
	// identity, so only the wsn fallback can succeed.
	e := &pki.EnrollFile{
		Host: "localhost", IP: "127.0.0.1", Port: frontPort,
		ServerNoisePub: f.noiseSrv, ServerVerifyCA: f.caPEM, Salt: f.salt,
	}
	csrPEM, noisePriv := newCSR(t, "enroll-both-domain")
	certPEM, err := client.Enroll(testCtx(t), client.EnrollOptions{
		Enroll: e, Connect: "domain", Verifier: f.verifier, DeviceName: "enroll-both-domain", CSR: csrPEM, NoisePriv: noisePriv,
	})
	if err != nil {
		t.Fatalf("Enroll connect=domain via both-terminated front: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("enrolled cert not PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatalf("enrolled cert not parseable: %v", err)
	}

	csrPEM, noisePriv = newCSR(t, "enroll-both-ip")
	_, err = client.Enroll(testCtx(t), client.EnrollOptions{
		Enroll: e, Connect: "ip", Verifier: f.verifier, DeviceName: "enroll-both-ip", CSR: csrPEM, NoisePriv: noisePriv,
	})
	if err == nil {
		t.Fatal("Enroll connect=ip must stay terminal on identity failure")
	}
	if !strings.Contains(err.Error(), "server identity check FAILED") {
		t.Fatalf("err = %v, want the terminal identity error", err)
	}
}

func TestWSNBusyWhileSessionHeld(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	static, err := clientStaticFrom(p.NoiseClientPriv)
	if err != nil {
		t.Fatal(err)
	}
	f.authorizeNoise(t, "laptop", static.Public)

	ctx := testCtx(t)
	held := wsnDial(t, ctx, f.addr, static, f.serverNoisePub(t))
	defer held.Close()
	// Hold the slot: send shell Hello and never exit.
	typ, nonce, err := protocol.ReadFrame(held)
	if err != nil || typ != protocol.TypeChallenge {
		t.Fatalf("held challenge: typ=%v err=%v", typ, err)
	}
	if err := protocol.WriteFrame(held, protocol.TypeResponse, auth.Response(f.verifier, nonce)); err != nil {
		t.Fatal(err)
	}
	var op [16]byte
	_, _ = rand.Read(op[:])
	if err := protocol.WriteJSON(held, protocol.TypeHello, protocol.Hello{
		Session: "shell", OpID: hex.EncodeToString(op[:]), Ts: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	// Wait until the slot is taken, then a second run must be refused.
	second := wsnDial(t, ctx, f.addr, static, f.serverNoisePub(t))
	_, _, errMsg := wsnSession(t, second, f.verifier, helloRun("echo nope"))
	if errMsg != "server busy — another session is active" {
		t.Fatalf("error = %q, want server busy", errMsg)
	}
}

// TestWSSNoiseSession exercises the carriage the deployed front uses: a
// normal TLS WebSocket upgrade (Host = cert identity) marked with
// Vps-Noise: 1, with an end-to-end Noise stream inside the frames. The front
// terminates TLS and sees only sealed bytes, so this is the path a
// Cloudflare → nginx route takes to the daemon.
func TestWSSNoiseSession(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	p.Port = f.port
	p.IP = "127.0.0.1"
	p.Host = "127.0.0.1"
	p.ReverseProxy = false
	p.DialProto = "wsn"

	var out bytes.Buffer
	code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo wss-noise-ok", &out)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code %d, output %q", code, out.String())
	}
	if !strings.Contains(out.String(), "wss-noise-ok") {
		t.Fatalf("stdout %q missing marker", out.String())
	}
}
