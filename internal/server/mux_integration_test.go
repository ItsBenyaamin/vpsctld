package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/client"
	"vpscontroller/internal/config"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// fixturePass satisfies the ≥16-char passphrase policy.
const fixturePass = "correct horse battery staple"

// muxFixture is the daemon-under-test for Tasks 10–16: real pki + config +
// Core behind one mux listener on 127.0.0.1:0, with a device enrolled over
// the real client path (enrolledProfile).
type muxFixture struct {
	t        *testing.T
	dir      string
	addr     string
	port     int
	caPEM    []byte
	verifier []byte
	salt     []byte
	noiseSrv []byte
	core     *Core
}

func startMux(t *testing.T) *muxFixture {
	t.Helper()
	return startMuxWithProtocol(t, "")
}

// startMuxWithProtocol is startMux with a pinned server listen protocol
// ("" = all five transports).
func startMuxWithProtocol(t *testing.T, proto string) *muxFixture {
	t.Helper()
	dir := t.TempDir()
	enrollPath := filepath.Join(dir, "client.enroll")
	if err := pki.Init(pki.InitOptions{
		DataDir:         dir,
		Host:            "127.0.0.1", // IP SAN — literal-host verification in tests
		Port:            443,
		DefaultProtocol: proto,
		Passphrase:      fixturePass,
		EnrollOut:       enrollPath,
		Out:             io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
	e, err := pki.ReadEnrollFile(enrollPath, fixturePass)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := config.LoadVerifier(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	core := NewCore(cfg, verifier, dir)
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := core.ListenMux(ctx, dir, "127.0.0.1", 0)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	return &muxFixture{
		t:        t,
		dir:      dir,
		addr:     ln.Addr().String(),
		port:     ln.Addr().(*net.TCPAddr).Port,
		caPEM:    e.ServerVerifyCA,
		verifier: verifier,
		salt:     cfg.Salt,
		noiseSrv: e.ServerNoisePub,
		core:     core,
	}
}

// enroll registers a device through the real no-cert bootstrap path and
// returns a profile usable with client.Dial/RunOnce.
func (f *muxFixture) enroll(name string) vault.Profile {
	f.t.Helper()
	_, devPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	noiseKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: name},
	}, devPriv)
	if err != nil {
		f.t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	certPEM, err := client.Enroll(context.Background(), client.EnrollOptions{
		Enroll:     &pki.EnrollFile{Host: "127.0.0.1", Port: f.port, ServerVerifyCA: f.caPEM, ServerNoisePub: f.noiseSrv},
		Verifier:   f.verifier,
		DeviceName: name,
		CSR:        csrPEM,
		NoisePriv:  noiseKey.Bytes(),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(devPriv)
	if err != nil {
		f.t.Fatal(err)
	}
	return vault.Profile{
		// Unique per fixture: the client's process-lifetime lastGood map
		// is keyed by profile ID, so a shared "laptop" would leak a
		// remembered (addr, protocol) across unrelated test servers — the
		// wsn pair from one test promoted ahead of the tcp walk in the
		// next (see TestMuxSPKIPinMismatchRejected).
		ID: name + "@" + f.addr, Name: name,
		Host: "127.0.0.1", Port: f.port,
		ServerVerifyCA:  f.caPEM,
		DeviceCert:      certPEM,
		DeviceKey:       pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		NoiseClientPriv: noiseKey.Bytes(),
		NoiseServerPub:  f.noiseSrv,
		Passphrase:      []byte(fixturePass),
		Salt:            f.salt,
	}
}

func (f *muxFixture) tlsClientConfig(verifyCA []byte, cert *tls.Certificate) *tls.Config {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(verifyCA) {
		f.t.Fatal("fixture CA not parseable")
	}
	cfg := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return cfg
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// Assertion 1: run over the raw TLS branch, end to end.
func TestMuxRunOnceOverRawBranch(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	var out bytes.Buffer
	code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo tcp-ok", &out)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "tcp-ok") {
		t.Fatalf("stdout = %q, want tcp-ok", out.String())
	}
}

// Assertion 2: a foreign CA is an identity failure — stable message, never
// retried.
func TestMuxWrongServerCAIsIdentityFailure(t *testing.T) {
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
	p.DialProto = "tcp" // pin TLS: the unpinned walk would fall through to wsn (noise, no CA check)

	_, err = client.RunOnce(testCtx(t), p, f.verifier, "echo nope", io.Discard)
	if !errors.Is(err, client.ErrServerIdentity) {
		t.Fatalf("err = %v, want ErrServerIdentity", err)
	}
	if !strings.Contains(err.Error(), "server identity check FAILED") {
		t.Fatalf("err = %q, want stable identity message", err)
	}
}

// Assertion 3: certless TLS + non-enroll Hello dies at the identity gate
// with the exact wire string, before any handler; stdout never flows.
func TestMuxCertlessPeerRejectedBeforeHandler(t *testing.T) {
	f := startMux(t)
	conn, err := tls.Dial("tcp", f.addr, f.tlsClientConfig(f.caPEM, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	if _, err := conn.Write([]byte(branchMagic)); err != nil {
		t.Fatal(err)
	}
	typ, nonce, err := protocol.ReadFrame(conn)
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}
	if typ != protocol.TypeChallenge || len(nonce) != 32 {
		t.Fatalf("got frame %#02x len %d, want Challenge/32", byte(typ), len(nonce))
	}
	if err := protocol.WriteFrame(conn, protocol.TypeResponse, auth.Response(f.verifier, nonce)); err != nil {
		t.Fatal(err)
	}
	var op [16]byte
	if _, err := rand.Read(op[:]); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteJSON(conn, protocol.TypeHello, protocol.Hello{
		Session: "run", OpID: hex.EncodeToString(op[:]), Ts: time.Now().Unix(), Cmd: "id",
	}); err != nil {
		t.Fatal(err)
	}

	var (
		sawError  bool
		sawStdout bool
	)
	for {
		typ, payload, err := protocol.ReadFrame(conn)
		if err != nil {
			break // server closed — expected
		}
		switch typ {
		case protocol.TypeStdout:
			sawStdout = true
		case protocol.TypeExit:
			t.Fatalf("certless peer reached a handler (Exit frame)")
		case protocol.TypeError:
			sawError = true
			if !strings.Contains(string(payload), "device not authorized") {
				t.Fatalf("error payload = %s, want device not authorized", payload)
			}
		}
	}
	if !sawError {
		t.Fatal("never received the identity-gate error")
	}
	if sawStdout {
		t.Fatal("stdout reached a certless peer")
	}
}

// Assertion 4: wrong verifier is a stable auth rejection.
func TestMuxWrongVerifierRejected(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	wrong := bytes.Repeat([]byte{0xAA}, 32)
	_, err := client.RunOnce(testCtx(t), p, wrong, "echo nope", io.Discard)
	if err == nil || err.Error() != "authentication rejected by server" {
		t.Fatalf("err = %v, want authentication rejected by server", err)
	}
}

// Assertion 5: SPKI pin — the serial is allowlisted but the presented
// key differs → rejected.
func TestMuxSPKIPinMismatchRejected(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	// Pin TLS: the SPKI check lives on the certificate path, while the
	// unpinned walk would fall through to wsn (Noise identity, no pin) and
	// legitimately succeed — same reason as TestMuxWrongServerCAIsIdentityFailure.
	p.DialProto = "tcp"
	attackerPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(attackerPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Modify(f.dir, func(s *config.Server) error {
		for i := range s.Authorized {
			if s.Authorized[i].Name == "laptop" {
				s.Authorized[i].TlsPub = spki
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, err = client.RunOnce(testCtx(t), p, f.verifier, "echo nope", io.Discard)
	if err == nil || err.Error() != "device not authorized — re-enroll with vpsctl setup" {
		t.Fatalf("err = %v, want device not authorized — re-enroll with vpsctl setup", err)
	}
}

// Assertion 6: a revoked device re-reads from disk and is rejected with the
// long-form stable message; stdout never flows.
func TestMuxRevokedDeviceRejected(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	if err := config.Modify(f.dir, func(s *config.Server) error {
		return s.Revoke("laptop")
	}); err != nil {
		t.Fatal(err)
	}
	_, err := client.RunOnce(testCtx(t), p, f.verifier, "echo nope", io.Discard)
	if err == nil || err.Error() != "device not authorized — re-enroll with vpsctl setup" {
		t.Fatalf("err = %v, want device not authorized — re-enroll with vpsctl setup", err)
	}
}

// Assertion 7: bootstrap enrollment without a client cert returns a device
// certificate that chains to the fixture CA.
func TestMuxEnrollmentBootstrapSignsDeviceCert(t *testing.T) {
	f := startMux(t)
	p := f.enroll("bootstrap")
	block, _ := pem.Decode(p.DeviceCert)
	if block == nil {
		t.Fatal("device cert not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(f.caPEM) {
		t.Fatal("fixture CA not parseable")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("device cert does not chain to fixture CA: %v", err)
	}
}

// Assertion 7b: a closed enrollment window rejects the bootstrap.
func TestMuxClosedEnrollmentRejected(t *testing.T) {
	f := startMux(t)
	if err := config.Modify(f.dir, func(s *config.Server) error {
		s.EnrollmentClosed = true
		return nil
	}); err != nil {
		t.Fatal(err)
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
		Subject: pkix.Name{CommonName: "late"},
	}, devPriv)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	_, err = client.Enroll(testCtx(t), client.EnrollOptions{
		Enroll:     &pki.EnrollFile{Host: "127.0.0.1", Port: f.port, ServerVerifyCA: f.caPEM, ServerNoisePub: f.noiseSrv},
		Verifier:   f.verifier,
		DeviceName: "late",
		CSR:        csrPEM,
		NoisePriv:  noiseKey.Bytes(),
	})
	if err == nil || err.Error() != "enrollment closed" {
		t.Fatalf("err = %v, want enrollment closed", err)
	}
}

// Assertion 8: the handshake window admits 16 concurrent occupants; the 17th
// is dropped (closed, not wedged) — H4.
func TestMuxHandshakeWindowCapsAt16(t *testing.T) {
	f := startMux(t)
	var held []net.Conn
	for i := 1; i <= config.DefaultMaxHandshakes; i++ {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(i))}}
		c, err := d.Dial("tcp", f.addr)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	deadline := time.Now().Add(3 * time.Second)
	for f.core.hsPeak.Load() < config.DefaultMaxHandshakes && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := f.core.hsPeak.Load(); got != config.DefaultMaxHandshakes {
		t.Fatalf("handshakePeak = %d, want %d", got, config.DefaultMaxHandshakes)
	}

	// 17th: semaphore full → dropped immediately, never wedged.
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 17)}}
	c17, err := d.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c17.Close()
	_ = c17.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c17.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("17th connection read err = %v, want EOF (dropped)", err)
	}
}

// Assertion 9: unknown first bytes are closed, and the listener keeps
// serving afterwards.
func TestMuxUnknownByteClosesConnectionAndListenerSurvives(t *testing.T) {
	f := startMux(t)
	for _, b := range []byte{0x00, 'X'} {
		c, err := net.Dial("tcp", f.addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("byte %#02x: read err = %v, want EOF", b, err)
		}
		_ = c.Close()
	}
	p := f.enroll("laptop")
	var out bytes.Buffer
	code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo still-alive", &out)
	if err != nil || code != 0 || !strings.Contains(out.String(), "still-alive") {
		t.Fatalf("listener broken after garbage: code=%d out=%q err=%v", code, out.String(), err)
	}
}

// Assertion 8b: a flood of idle sockets is capped (H1/H4 — excess closed,
// handshake window bounded) and the listener still serves a legit run.
func TestMuxIdleFloodDoesNotWedgeListener(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")

	var held []net.Conn
	for i := 1; i <= 200; i++ {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(i))}}
		c, err := d.Dial("tcp", f.addr)
		if err != nil {
			t.Fatalf("idle dial %d: %v", i, err)
		}
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	// The idle sockets occupy the handshake window until the 5s
	// classification deadline reaps them.
	deadline := time.Now().Add(8 * time.Second)
	for f.core.hsAct.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}

	var out bytes.Buffer
	code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo flood-ok", &out)
	if err != nil || code != 0 || !strings.Contains(out.String(), "flood-ok") {
		t.Fatalf("run after flood: code=%d out=%q err=%v", code, out.String(), err)
	}
}

// Post-handshake classification: unregistered branches close the connection;
// once registered, GET/PRI/POST route to their hooks (mux hooks,
// Tasks 11–13 register for real).
func TestMuxBranchClassification(t *testing.T) {
	f := startMux(t)
	origWS, origGRPC, origHTTP := getBranchWS(), getBranchGRPC(), getBranchHTTP()
	t.Cleanup(func() {
		setBranchWS(origWS)
		setBranchGRPC(origGRPC)
		setBranchHTTP(origHTTP)
	})

	// Unregistered: matching classification is closed with zero response
	// bytes — never a 101 upgrade, never a Challenge (assertion 9).
	// Tasks 11+ register real branches via init(), so nil them explicitly.
	setBranchWS(nil)
	setBranchGRPC(nil)
	setBranchHTTP(nil)
	for _, payload := range [][]byte{
		[]byte("GET /ws HTTP/1.1\r\nHost: x\r\n\r\n"),
		[]byte("POST /exec HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"),
	} {
		c, err := tls.Dial("tcp", f.addr, f.tlsClientConfig(f.caPEM, nil))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(payload); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 64)
		if n, err := c.Read(buf); !errors.Is(err, io.EOF) || n != 0 {
			t.Fatalf("nil branch for %q: read n=%d err=%v bytes=%q, want 0 bytes + EOF", payload[:4], n, err, buf[:n])
		}
		_ = c.Close()
	}

	var wsHit, grpcHit, httpHit atomic.Bool
	setBranchWS(branchRecorder(&wsHit))
	setBranchGRPC(branchRecorder(&grpcHit))
	setBranchHTTP(branchRecorder(&httpHit))
	t.Cleanup(func() {
		setBranchWS(origWS)
		setBranchGRPC(origGRPC)
		setBranchHTTP(origHTTP)
	})

	for _, tc := range []struct {
		name    string
		payload []byte
		hit     *atomic.Bool
	}{
		{"ws", []byte("GET /ws HTTP/1.1\r\nHost: x\r\n\r\n"), &wsHit},
		{"grpc", []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), &grpcHit},
		{"http", []byte("POST /run HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"), &httpHit},
	} {
		c, err := tls.Dial("tcp", f.addr, f.tlsClientConfig(f.caPEM, nil))
		if err != nil {
			t.Fatalf("%s dial: %v", tc.name, err)
		}
		if _, err := c.Write(tc.payload); err != nil {
			t.Fatalf("%s write: %v", tc.name, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Read(make([]byte, 1)) // handler returns → conn closes
		_ = c.Close()
		deadline := time.Now().Add(2 * time.Second)
		for !tc.hit.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !tc.hit.Load() {
			t.Fatalf("%s branch not invoked", tc.name)
		}
	}
}

// Server-side single-protocol listening: a named DefaultProtocol makes the
// mux drop every other transport (tcp-only refuses wsn/http, wsn-only
// refuses tcp/ws), while the pinned transport still serves a full session.
// "" (all five) is covered by the rest of the suite.
func TestSingleProtocolListening(t *testing.T) {
	runPinned := func(t *testing.T, f *muxFixture, p vault.Profile, proto, marker string) {
		t.Helper()
		p.DialProto = proto
		var out bytes.Buffer
		code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo "+marker, &out)
		if err != nil {
			t.Fatalf("%s run: %v", proto, err)
		}
		if code != 0 || !strings.Contains(out.String(), marker) {
			t.Fatalf("%s run: code=%d out=%q, want %q", proto, code, out.String(), marker)
		}
	}
	refused := func(t *testing.T, f *muxFixture, p vault.Profile, proto string) {
		t.Helper()
		p.DialProto = proto
		if _, err := client.RunOnce(testCtx(t), p, f.verifier, "echo nope", io.Discard); err == nil {
			t.Fatalf("%s must be refused by a %s-only server", proto, f.core.cfg.DefaultProtocol)
		}
	}

	t.Run("wsn-only", func(t *testing.T) {
		f := startMuxWithProtocol(t, "wsn")
		p := f.enroll("laptop")
		static, err := clientStaticFrom(p.NoiseClientPriv)
		if err != nil {
			t.Fatal(err)
		}
		f.authorizeNoise(t, "laptop", static.Public)

		refused(t, f, p, "tcp")
		refused(t, f, p, "ws")
		runPinned(t, f, p, "wsn", "wsn-only-ok")
	})

	t.Run("tcp-only", func(t *testing.T) {
		f := startMuxWithProtocol(t, "tcp")
		p := f.enroll("laptop")

		refused(t, f, p, "wsn")
		// http is not a stream transport (RunOnce's dialer excludes it
		// locally), so exercise the one-shot runner directly: its
		// cleartext POST must be dropped at the mux.
		if _, err := client.RunHTTP(testCtx(t), p, f.verifier, "echo nope", io.Discard); err == nil {
			t.Fatal("http must be refused by a tcp-only server")
		}
		runPinned(t, f, p, "tcp", "tcp-only-ok")
	})
}

// branchRecorder is a branchHandler that only records the invocation.
func branchRecorder(hit *atomic.Bool) branchHandler {
	return func(*Core, context.Context, net.Conn, *bufio.Reader) error {
		hit.Store(true)
		return nil
	}
}
