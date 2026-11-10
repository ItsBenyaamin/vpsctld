package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/config"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
)

// One Argon2id derivation for the whole test binary (64 MiB — far too slow to
// redo per test).
var testVerifier = auth.KDF("pw", []byte("salt"))

func hexOpID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func testDevice(name string) config.Device {
	return config.Device{
		Name:     name,
		Serial:   "aa",
		TlsPub:   []byte("test-spki-public-key-material"),
		NoisePub: bytes.Repeat([]byte{7}, 32),
	}
}

// testCore builds a Core over a bare data dir: config.json with one
// authorized device, no PKI (only enroll tests need it).
func testCore(t *testing.T) (*Core, config.Device) {
	t.Helper()
	dir := t.TempDir()                           // needs 0700 for config.CheckPerms — this test
	if err := os.Chmod(dir, 0o700); err != nil { // environment's temp
		t.Fatal(err) // dir may come back looser
	}
	dev := testDevice("test-device")
	cfg := &config.Server{
		Host: "example.com", HandshakeSec: 5, IdleSec: 600, MaxSessions: 1,
		Authorized: []config.Device{dev},
	}
	if err := cfg.Save(dir); err != nil {
		t.Fatalf("save config: %v", err)
	}
	c := NewCore(cfg, testVerifier, dir)
	// Parked PTYs must never outlive the test that created them.
	t.Cleanup(c.shutdownParkedShells)
	return c, dev
}

// enrollCore builds a Core over a fully initialized data dir (CA + keys +
// verifier) with one pre-existing device so the session slot can be held.
func enrollCore(t *testing.T) (*Core, config.Device) {
	t.Helper()
	dir := t.TempDir()
	if err := pki.Init(pki.InitOptions{
		DataDir: dir, Host: "example.com",
		Passphrase: "test-passphrase-0123456789", Out: io.Discard,
	}); err != nil {
		t.Fatalf("pki.Init: %v", err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	existing := testDevice("existing-device")
	existing.Serial = "zz"
	cfg.Authorized = append(cfg.Authorized, existing)
	if err := cfg.Save(dir); err != nil {
		t.Fatalf("save config: %v", err)
	}
	return NewCore(cfg, testVerifier, dir), existing
}

func TestCoreUsesConfiguredLimits(t *testing.T) {
	cfg := &config.Server{
		MaxSessions: 2, MaxConnections: 3, MaxConnectionsPerIP: 1, MaxHandshakes: 2,
	}
	c := NewCore(cfg, testVerifier, t.TempDir())
	if cap(c.slots) != 2 || cap(c.hsSem) != 2 {
		t.Fatalf("slots=%d hsSem=%d, want 2/2", cap(c.slots), cap(c.hsSem))
	}
	if !c.enterConn("198.51.100.1") {
		t.Fatal("first connection refused")
	}
	if c.enterConn("198.51.100.1") {
		t.Fatal("per-IP cap not enforced")
	}
	if !c.enterConn("198.51.100.2") || !c.enterConn("198.51.100.3") {
		t.Fatal("global cap refused below its limit")
	}
	if c.enterConn("198.51.100.4") {
		t.Fatal("global cap not enforced")
	}
}

// startConn runs ServeConn against one end of a net.Pipe.
func startConn(c *Core, meta ConnMeta) (cli net.Conn, done chan error) {
	srv, cli := net.Pipe()
	done = make(chan error, 1)
	go func() { done <- c.ServeConn(context.Background(), srv, meta) }()
	return cli, done
}

func readFrameT(t *testing.T, cli net.Conn) (protocol.Type, []byte) {
	t.Helper()
	_ = cli.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = cli.SetDeadline(time.Time{}) }()
	typ, payload, err := protocol.ReadFrame(cli)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return typ, payload
}

// challenge performs the server Challenge → Response round and returns the
// nonce so enrollment tests can bind their Hello proof to it.
func challenge(t *testing.T, cli net.Conn) []byte {
	t.Helper()
	typ, nonce := readFrameT(t, cli)
	if typ != protocol.TypeChallenge || len(nonce) != 32 {
		t.Fatalf("want 32B challenge, got %#02x %d bytes", typ, len(nonce))
	}
	_ = cli.SetDeadline(time.Now().Add(10 * time.Second))
	if err := protocol.WriteFrame(cli, protocol.TypeResponse, auth.Response(testVerifier, nonce)); err != nil {
		t.Fatalf("response: %v", err)
	}
	_ = cli.SetDeadline(time.Time{})
	return nonce
}

// hello writes a Hello, defaulting Ts to now unless the test set one.
func hello(t *testing.T, cli net.Conn, h protocol.Hello) {
	t.Helper()
	if h.Ts == 0 {
		h.Ts = time.Now().Unix()
	}
	_ = cli.SetDeadline(time.Now().Add(10 * time.Second))
	if err := protocol.WriteJSON(cli, protocol.TypeHello, h); err != nil {
		t.Fatalf("hello: %v", err)
	}
	_ = cli.SetDeadline(time.Time{})
}

func writeStdin(t *testing.T, cli net.Conn, s string) {
	t.Helper()
	_ = cli.SetDeadline(time.Now().Add(10 * time.Second))
	if err := protocol.WriteFrame(cli, protocol.TypeStdin, []byte(s)); err != nil {
		t.Fatalf("stdin: %v", err)
	}
	_ = cli.SetDeadline(time.Time{})
}

// readUntil reads frames, appending Stdout payloads to out, until stop
// matches. Fails the test on any Error frame.
func readUntil(t *testing.T, cli net.Conn, out *[]byte, stop func(protocol.Type, []byte) bool) {
	t.Helper()
	_ = cli.SetDeadline(time.Now().Add(15 * time.Second))
	defer func() { _ = cli.SetDeadline(time.Time{}) }()
	for {
		typ, payload, err := protocol.ReadFrame(cli)
		if err != nil {
			t.Fatalf("read frame: %v", err)
		}
		if typ == protocol.TypeError {
			t.Fatalf("unexpected error frame: %s", payload)
		}
		if out != nil && typ == protocol.TypeStdout {
			*out = append(*out, payload...)
		}
		if stop(typ, payload) {
			return
		}
	}
}

func drainUntilExit(t *testing.T, cli net.Conn) []byte {
	t.Helper()
	var out []byte
	readUntil(t, cli, &out, func(typ protocol.Type, _ []byte) bool {
		return typ == protocol.TypeExit
	})
	return out
}

func exitCode(t *testing.T, payload []byte) int {
	t.Helper()
	var ex protocol.ExitMsg
	if err := json.Unmarshal(payload, &ex); err != nil {
		t.Fatalf("exit payload: %v", err)
	}
	return ex.Code
}

// Ack must precede execution; stdout streams; remote exit code propagates.
func TestServeConnRunAcksThenStreamsAndExits(t *testing.T) {
	c, dev := testCore(t)
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "echo hi; exit 3"})

	typ, _ := readFrameT(t, cli) // FIRST frame must be Ack
	if typ != protocol.TypeAck {
		t.Fatalf("want Ack first, got %#02x", typ)
	}
	var out []byte
	readUntil(t, cli, &out, func(typ protocol.Type, payload []byte) bool {
		if typ == protocol.TypeExit {
			if code := exitCode(t, payload); code != 3 {
				t.Fatalf("exit code %d, want 3", code)
			}
			return true
		}
		return false
	})
	if !strings.Contains(string(out), "hi") {
		t.Fatalf("output %q does not contain hi", out)
	}
	if err := <-done; err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

// Three separate connections presenting the same op_id execute the command
// exactly once — the rest are served from the cache (spec §5.9).
func TestDuplicateOpIDNeverReexecutes(t *testing.T) {
	c, dev := testCore(t)
	marker := filepath.Join(t.TempDir(), "runs")
	op := hexOpID(t)
	for i := 0; i < 3; i++ {
		cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
		challenge(t, cli)
		hello(t, cli, protocol.Hello{Session: "run", OpID: op, Cmd: "echo ran >> " + marker})
		drainUntilExit(t, cli)
		_ = cli.Close()
		if err := <-done; err != nil {
			t.Fatalf("conn %d: %v", i, err)
		}
	}
	b, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("marker: %v", err)
	}
	if n := strings.Count(string(b), "ran"); n != 1 {
		t.Fatalf("command executed %d times, want exactly 1", n)
	}
}

// Passphrase-proven enroll: real CSR in, signed cert PEM out, allowlist
// persisted under the config lock (C3) and mirrored into the snapshot.
func TestEnrollSignsCSRAndAddsDevice(t *testing.T) {
	c, _ := enrollCore(t)
	cli, _ := startConn(c, ConnMeta{NeedsChallenge: true})
	nonce := challenge(t, cli)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, priv)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	noisePub := bytes.Repeat([]byte{9}, 32)

	h := protocol.Hello{
		Session: "enroll", OpID: hexOpID(t),
		CSR: csrPEM, NoisePub: noisePub, DeviceName: "laptop",
	}
	h.Proof = auth.EnrollProof(testVerifier, nonce, &h)
	hello(t, cli, h)
	typ, out := readFrameT(t, cli)
	if typ != protocol.TypeStdout || !bytes.Contains(out, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("want cert stdout, got %#02x %s", typ, out)
	}
	typ, payload := readFrameT(t, cli)
	if typ != protocol.TypeExit || exitCode(t, payload) != 0 {
		t.Fatalf("want exit 0, got %#02x %s", typ, payload)
	}

	cfg, err := config.Load(c.dataDir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	found := false
	for _, d := range cfg.Authorized {
		if d.Name == "laptop" {
			found = true
			if d.Serial == "" || len(d.TlsPub) == 0 {
				t.Fatalf("device missing serial/spki: %+v", d)
			}
			if !bytes.Equal(d.NoisePub, noisePub) {
				t.Fatalf("noise pub = %x, want %x", d.NoisePub, noisePub)
			}
		}
	}
	if !found {
		t.Fatal("enrolled device not persisted to config.json")
	}
	// Write-through snapshot keeps c.cfg in sync with our own writes.
	snapFound := false
	for _, d := range c.cfg.Authorized {
		if d.Name == "laptop" {
			snapFound = true
		}
	}
	if !snapFound {
		t.Fatal("snapshot not updated after enroll")
	}
}

// A serial that is not in the allowlist (or an SPKI mismatch) is rejected
// with the wire-form message before any session work (C1).
func TestUnenrolledSerialRejected(t *testing.T) {
	c, _ := testCore(t)
	cli, _ := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: "deadbeef", PeerPub: []byte("attacker-spki")})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "id"})
	typ, payload := readFrameT(t, cli)
	if typ != protocol.TypeError || !strings.Contains(string(payload), "device not authorized") {
		t.Fatalf("want device-not-authorized, got %#02x %s", typ, payload)
	}
}

// The single session slot is shared by every transport and device: while a
// shell holds it, a second session gets the exact busy string as its very
// first frame (spec §5.10, §7 — no failover, exit 2 client-side).
func TestSecondSessionGetsBusyError(t *testing.T) {
	c, dev := testCore(t)
	cli1, done1 := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli1)
	hello(t, cli1, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, cli1); typ != protocol.TypeAck {
		t.Fatalf("session1 want Ack, got %#02x", typ)
	}
	defer func() { _ = cli1.Close(); <-done1 }()

	cli2, done2 := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli2)
	hello(t, cli2, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "id"})
	typ, payload := readFrameT(t, cli2)
	if typ != protocol.TypeError || !strings.Contains(string(payload), "server busy — another session is active") {
		t.Fatalf("want busy error as first frame, got %#02x %s", typ, payload)
	}
	_ = cli2.Close()
	<-done2
}

// enroll bypasses the session cap entirely — provisioning always works,
// even while a session is active (spec §5.10).
func TestEnrollBypassesSessionCap(t *testing.T) {
	c, dev := enrollCore(t)

	// Hold the slot with an active shell.
	shell, shellDone := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, shell)
	hello(t, shell, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, shell); typ != protocol.TypeAck {
		t.Fatalf("shell want Ack, got %#02x", typ)
	}
	defer func() { _ = shell.Close(); <-shellDone }()

	// Enroll must succeed anyway — never "server busy".
	cli, _ := startConn(c, ConnMeta{NeedsChallenge: true})
	nonce := challenge(t, cli)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, priv)
	if err != nil {
		t.Fatal(err)
	}
	h := protocol.Hello{
		Session: "enroll", OpID: hexOpID(t),
		CSR:        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
		NoisePub:   bytes.Repeat([]byte{9}, 32),
		DeviceName: "laptop-while-busy",
	}
	h.Proof = auth.EnrollProof(testVerifier, nonce, &h)
	hello(t, cli, h)
	typ, out := readFrameT(t, cli)
	if typ != protocol.TypeStdout || !bytes.Contains(out, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("enroll while busy: want cert stdout, got %#02x %s", typ, out)
	}
}

// Wrong passphrase: authentication failed, and no Stdout frame is ever sent.
func TestWrongPassphraseRejectedBeforeAnyOutput(t *testing.T) {
	c, dev := testCore(t)
	cli, _ := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	typ, nonce := readFrameT(t, cli)
	if typ != protocol.TypeChallenge {
		t.Fatalf("want challenge, got %#02x", typ)
	}
	wrong := auth.KDF("wrong-passphrase", []byte("salt"))
	_ = cli.SetDeadline(time.Now().Add(10 * time.Second))
	if err := protocol.WriteFrame(cli, protocol.TypeResponse, auth.Response(wrong, nonce)); err != nil {
		t.Fatal(err)
	}
	typ, payload := readFrameT(t, cli)
	if typ != protocol.TypeError || !strings.Contains(string(payload), "authentication failed") {
		t.Fatalf("want auth-failed error, got %#02x %s", typ, payload)
	}
	if typ == protocol.TypeStdout {
		t.Fatal("stdout sent before authentication")
	}
	_ = cli.SetDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := protocol.ReadFrame(cli); err == nil {
		t.Fatal("connection still open after auth failure")
	}
}

// Freshness: |now − ts| ≤ 60 s, enforced before anything else uses the Hello.
func TestStaleTSHelloRejected(t *testing.T) {
	c, dev := testCore(t)
	cli, _ := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{
		Session: "run", OpID: hexOpID(t), Cmd: "id",
		Ts: time.Now().Unix() - 300,
	})
	typ, payload := readFrameT(t, cli)
	if typ != protocol.TypeError || !strings.Contains(string(payload), "stale") {
		t.Fatalf("want stale rejection, got %#02x %s", typ, payload)
	}
}

// session-kind matrix: the http one-shot caller may not open a shell
// (spec §7: `shell not allowed`).
func TestShellNotAllowedForHTTPCaller(t *testing.T) {
	c, dev := testCore(t)
	var np [32]byte
	copy(np[:], dev.NoisePub)
	cli, _ := startConn(c, ConnMeta{
		PassphraseOK: true, HasNoisePeer: true, NoisePeer: np, HTTPCaller: true,
	})
	hello(t, cli, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	typ, payload := readFrameT(t, cli)
	if typ != protocol.TypeError || !strings.Contains(string(payload), "shell not allowed") {
		t.Fatalf("want shell-not-allowed, got %#02x %s", typ, payload)
	}
}

// Interactive shell over a PTY: winsize comes from Hello, stdin streams in,
// stdout streams back, and `exit` yields Exit{0} (spec §5.7).
func TestServeConnShellPTY(t *testing.T) {
	c, dev := testCore(t)
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 132, Rows: 43})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}

	var out []byte
	writeStdin(t, cli, "stty size\n")
	readUntil(t, cli, &out, func(_ protocol.Type, _ []byte) bool {
		return bytes.Contains(out, []byte("43 132"))
	})

	writeStdin(t, cli, "echo $((6*7))\n")
	readUntil(t, cli, &out, func(_ protocol.Type, _ []byte) bool {
		return bytes.Contains(out, []byte("42"))
	})

	writeStdin(t, cli, "exit\n")
	readUntil(t, cli, &out, func(typ protocol.Type, payload []byte) bool {
		if typ == protocol.TypeExit {
			if code := exitCode(t, payload); code != 0 {
				t.Fatalf("shell exit code %d, want 0", code)
			}
			return true
		}
		return false
	})
	if err := <-done; err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

type idleProbe struct {
	closed, idle bool
}

func (p *idleProbe) Close() error       { p.closed = true; return nil }
func (p *idleProbe) CloseOnIdle() error { p.idle = true; return nil }

func TestCloseOnIdlePrefersTransportHook(t *testing.T) {
	p := &idleProbe{}
	closeOnIdle(p)
	if p.closed || !p.idle {
		t.Fatalf("idle close used Close=%v hook=%v, want hook only", p.closed, p.idle)
	}
}

func TestRunDiesWhenClientDisconnects(t *testing.T) {
	c, dev := testCore(t)
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "sleep 30"})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}
	start := time.Now()
	_ = cli.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("run session survived client disconnect")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("disconnect teardown took %v", d)
	}
}

func TestShellShutsDownWhenClientDisconnects(t *testing.T) {
	c, dev := testCore(t)
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}
	_ = cli.Close()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatal("shell session survived client disconnect")
	}
}

// drainFrames consumes server frames in the background, like a real client:
// the shell's output pump must stay healthy so the *input* path is the only
// thing that can wedge. Exits when the connection closes.
func drainFrames(cli net.Conn) {
	go func() {
		for {
			if _, _, err := protocol.ReadFrame(cli); err != nil {
				return
			}
		}
	}()
}

// fillPTY sends 4 MiB of stdin — far past any PTY queue — and returns once the
// flow stalls (a reader that blocks on the PTY) or the whole budget is sent (a
// reader that keeps accepting and dropping). Either way the PTY writer is
// parked on a full queue: this is the freeze.
func fillPTY(t *testing.T, cli net.Conn) {
	t.Helper()
	const frames = 128 // 128 × 32 KiB = 4 MiB
	buf := bytes.Repeat([]byte("x"), 32<<10)
	var sent atomic.Int64
	go func() {
		_ = cli.SetWriteDeadline(time.Now().Add(5 * time.Second))
		for i := 0; i < frames; i++ {
			if err := protocol.WriteFrame(cli, protocol.TypeStdin, buf); err != nil {
				return
			}
			sent.Add(1)
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	last, stable := int64(-1), time.Now()
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		n := sent.Load()
		if n >= frames {
			return // every byte accepted (or dropped by the fixed reader)
		}
		if n != last {
			last, stable = n, time.Now()
			continue
		}
		if n > 0 && time.Since(stable) > 300*time.Millisecond {
			return // wedged: nothing is accepting stdin any more
		}
	}
	t.Fatal("stdin never backed up")
}

// A client that vanishes while its PTY input queue is full must still free the
// single session slot promptly: the frame reader may never block on the PTY.
func TestShellShutsDownWhenClientDisconnectsWithFullPTY(t *testing.T) {
	c, dev := testCore(t)
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}
	drainFrames(cli)
	defer cli.Close()

	writeStdin(t, cli, "sleep 30\n") // foreground process that never reads stdin
	fillPTY(t, cli)

	start := time.Now()
	_ = cli.Close()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatal("shell survived a client disconnect behind a full PTY")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("disconnect teardown took %v", d)
	}
	release, ok := c.acquireSlot()
	if !ok {
		t.Fatal("session slot was not released")
	}
	release()
}

// The idle watchdog must also free the slot when the PTY is full: it only
// closes the socket, so the frame reader has to notice and trigger teardown.
func TestShellIdleFreesSlotWithFullPTY(t *testing.T) {
	c, dev := testCore(t)
	c.cfg.IdleSec = 1
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}
	drainFrames(cli)
	defer cli.Close()

	writeStdin(t, cli, "sleep 30\n")
	fillPTY(t, cli)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("idle close did not free the session slot behind a full PTY")
	}
	release, ok := c.acquireSlot()
	if !ok {
		t.Fatal("session slot was not released after idle")
	}
	release()
}

// shrinkLiveness shortens the watchdog for one test and restores it.
func shrinkLiveness(t *testing.T, tick, timeout time.Duration) {
	t.Helper()
	oldTick, oldTimeout := shellLivenessTick, shellLivenessTimeout
	shellLivenessTick, shellLivenessTimeout = tick, timeout
	t.Cleanup(func() { shellLivenessTick, shellLivenessTimeout = oldTick, oldTimeout })
}

// A ping from the client proves it speaks end-to-end liveness; once it goes
// silent the daemon must tear the shell down even though the transport (a
// proxy in front of it) stays open. Without this the slot stays busy until the
// ten-minute idle close — the deployed "server busy" leak.
func TestShellLivenessTimeoutFreesSlot(t *testing.T) {
	shrinkLiveness(t, 50*time.Millisecond, 200*time.Millisecond)
	c, dev := testCore(t)
	c.cfg.IdleSec = 600 // idle must not be what frees the slot
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}
	drainFrames(cli)
	defer cli.Close() // never closed before the watchdog fires: the transport stays up

	writeStdin(t, cli, "sleep 30\n")
	fillPTY(t, cli) // also wedges the PTY so the reader-only path is exercised

	if err := protocol.WriteFrame(cli, protocol.TypePing, nil); err != nil {
		t.Fatalf("ping: %v", err)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("silent client behind an open transport kept the session alive")
	}
	release, ok := c.acquireSlot()
	if !ok {
		t.Fatal("session slot was not released after liveness timeout")
	}
	release()
}

// An explicit TypeDetach (the client's Ctrl+]) must free the slot at once,
// without waiting for a transport close the proxy may never propagate.
func TestShellDetachFreesSlotImmediately(t *testing.T) {
	shrinkLiveness(t, time.Hour, time.Hour) // liveness must not be what frees it
	c, dev := testCore(t)
	c.cfg.IdleSec = 600
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}
	drainFrames(cli)
	defer cli.Close()

	writeStdin(t, cli, "sleep 30\n")
	fillPTY(t, cli)

	start := time.Now()
	if err := protocol.WriteFrame(cli, protocol.TypeDetach, nil); err != nil {
		t.Fatalf("detach: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("TypeDetach did not end the session")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("detach teardown took %v", d)
	}
	release, ok := c.acquireSlot()
	if !ok {
		t.Fatal("session slot was not released after detach")
	}
	release()
}
