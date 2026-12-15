// Package e2e drives the built vpsctld/vpsctl binaries end-to-end.
// One server instance serves the whole matrix — by default
// (init without --protocol) all five protocols listen.
package e2e

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	vaultPass = "correct horse battery staple"
	// connPass is the server's connection passphrase — set by init below and
	// read back by tests via server.connPass. The default matches the init
	// stdin in startServer.
	connPass = "connection-secret-16ch"
)

// freePort returns a currently-free TCP port on 127.0.0.1.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// server is a running vpsctld instance plus its data dir.
type server struct {
	dataDir string
	tcpPort int
	enroll  string
	caFP    string
	noiseFP string
	cmd     *exec.Cmd
	stop    func()
}

// startServer runs vpsctld init + server in t.TempDir and waits for the
// TCP mux to accept connections. Returns the bound server and a stop func.
func startServer(t *testing.T) *server { return startServerInit(t) }

// startServerInit is startServer with extra `vpsctld init` flags (for
// example --hardened), so a test can pin the daemon's wire policy.
func startServerInit(t *testing.T, initArgs ...string) *server {
	t.Helper()
	bin := buildBinaries(t)

	dataDir := filepath.Join(t.TempDir(), "server")
	tcpPort := freePort(t)
	enrollPath := filepath.Join(t.TempDir(), "client.enroll")

	// init — passphrase piped twice (non-TTY path). Must be ≥16 chars
	// (pki.VerifyPassphrasePolicy) and is what every client setup will use.
	initIn := strings.NewReader(connPass + "\n" + connPass + "\n")
	initOut := &bytes.Buffer{}
	initCmd := exec.Command(bin.vpsctld, append([]string{"init",
		"--data-dir", dataDir,
		"--host", "127.0.0.1",
		"--port", strconv.Itoa(tcpPort),
		"--bind", "127.0.0.1",
		"--out", enrollPath,
	}, initArgs...)...)
	initCmd.Stdin = initIn
	initCmd.Stdout = initOut
	initCmd.Stderr = initOut
	if err := initCmd.Run(); err != nil {
		t.Fatalf("vpsctld init: %v\n%s", err, initOut.String())
	}

	// Extract fingerprints from init output for setup --fingerprint.
	caFP, noiseFP := parseFingerprints(t, initOut.String())

	// server
	srv := &server{
		dataDir: dataDir,
		tcpPort: tcpPort,
		enroll:  enrollPath,
		caFP:    caFP,
		noiseFP: noiseFP,
	}
	srv.cmd = exec.Command(bin.vpsctld, "server", "--data-dir", dataDir)
	srv.cmd.Stdout = os.Stderr
	srv.cmd.Stderr = os.Stderr
	if err := srv.cmd.Start(); err != nil {
		t.Fatalf("start vpsctld: %v", err)
	}
	waitReady(t, tcpPort)

	srv.stop = stopFunc(srv.cmd)
	t.Cleanup(srv.stop)
	return srv
}

// stopFunc returns an idempotent stop for a running daemon.
func stopFunc(cmd *exec.Cmd) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = cmd.Process.Signal(os.Interrupt)
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
			}
		})
	}
}

// restart stops the daemon and starts a fresh one on the same ports/data.
func (s *server) restart(t *testing.T) {
	t.Helper()
	bin := buildBinaries(t)
	s.stop()
	s.cmd = exec.Command(bin.vpsctld, "server", "--data-dir", s.dataDir)
	s.cmd.Stdout = os.Stderr
	s.cmd.Stderr = os.Stderr
	if err := s.cmd.Start(); err != nil {
		t.Fatalf("restart vpsctld: %v", err)
	}
	s.stop = stopFunc(s.cmd)
	t.Cleanup(s.stop)
	waitReady(t, s.tcpPort)
}

// runVpsctld runs a one-shot vpsctld subcommand against s.dataDir.
func (s *server) runVpsctld(t *testing.T, args ...string) (string, error) {
	t.Helper()
	bin := buildBinaries(t)
	cmd := exec.Command(bin.vpsctld, append(args, "--data-dir", s.dataDir)...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// clientEnv returns the env for a vpsctl process rooted at cfgDir.
func clientEnv(cfgDir string) []string {
	return append(os.Environ(), "XDG_CONFIG_HOME="+cfgDir)
}

// setupClient enrolls a fresh device into a vault under cfgDir.
// fingerprint may be "" (auto-accept via y) or the CA hex fingerprint (the
// server's Noise fingerprint is passed too, as setup requires both).
func setupClient(t *testing.T, srv *server, cfgDir, deviceName, fingerprint string) {
	t.Helper()
	setupClientFlags(t, srv, cfgDir, deviceName, fingerprint)
}

// setupClientAllowCleartext models a legacy deployment with no TLS front for
// our identity: wsn reaches the daemon over cleartext, which is now opt-in.
func setupClientAllowCleartext(t *testing.T, srv *server, cfgDir, deviceName, fingerprint string) {
	t.Helper()
	setupClientFlags(t, srv, cfgDir, deviceName, fingerprint, "--allow-cleartext")
}

func setupClientFlags(t *testing.T, srv *server, cfgDir, deviceName, fingerprint string, extra ...string) {
	t.Helper()
	bin := buildBinaries(t)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)

	// Prompt order with --enroll + --fingerprint: conn pass, device name,
	// vault password, confirm vault password.
	// Without --fingerprint: + y confirm after fingerprints are shown.
	var stdin string
	stdin += connPass + "\n"
	if fingerprint == "" {
		stdin += "y\n"
	}
	stdin += deviceName + "\n"
	stdin += vaultPass + "\n"
	stdin += vaultPass + "\n"

	args := []string{"setup", "--enroll", srv.enroll}
	if fingerprint != "" {
		args = append(args, "--fingerprint", fingerprint, "--noise-fingerprint", srv.noiseFP)
	}
	args = append(args, extra...)
	cmd := exec.Command(bin.vpsctl, args...)
	cmd.Env = clientEnv(cfgDir)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("vpsctl setup: %v\n%s", err, out.String())
	}
}

// runClient runs vpsctl with the given args under cfgDir, piping the vault
// password on stdin. Returns stdout+stderr and the exit code.
func runClient(t *testing.T, cfgDir string, args ...string) (string, int) {
	t.Helper()
	return runClientEnv(t, cfgDir, nil, args...)
}

// runClientEnv is runClient with extra environment entries (KEY=VALUE).
func runClientEnv(t *testing.T, cfgDir string, extraEnv []string, args ...string) (string, int) {
	t.Helper()
	bin := buildBinaries(t)
	cmd := exec.Command(bin.vpsctl, args...)
	cmd.Env = append(clientEnv(cfgDir), extraEnv...)
	cmd.Stdin = strings.NewReader(vaultPass + "\n")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("vpsctl %v: %v", args, err)
	}
	return out.String(), code
}

// runClientStdin runs vpsctl with custom stdin (no default vault password).
func runClientStdin(t *testing.T, cfgDir string, stdin string, args ...string) (string, int) {
	t.Helper()
	bin := buildBinaries(t)
	cmd := exec.Command(bin.vpsctl, args...)
	cmd.Env = clientEnv(cfgDir)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("vpsctl %v: %v", args, err)
	}
	return out.String(), code
}

type binaries struct{ vpsctld, vpsctl string }

// buildBinaries builds both binaries once per test binary run.
var builtBinaries binaries

func buildBinaries(t *testing.T) binaries {
	t.Helper()
	if builtBinaries.vpsctld != "" {
		return builtBinaries
	}
	root := projectRoot(t)
	binDir := filepath.Join(root, "bin")
	build := func(pkg, name string) string {
		path := filepath.Join(binDir, name)
		cmd := exec.Command("go", "build", "-o", path, pkg)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, out)
		}
		return path
	}
	builtBinaries = binaries{
		vpsctld: build("./cmd/vpsctld", "vpsctld"),
		vpsctl:  build("./cmd/vpsctl", "vpsctl"),
	}
	return builtBinaries
}

func projectRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	t.Fatal("go.mod not found from e2e dir")
	return ""
}

func waitReady(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("server did not become ready on :%d", port)
}

func parseFingerprints(t *testing.T, out string) (ca, noise string) {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "CA fingerprint:") {
			ca = strings.TrimSpace(strings.TrimPrefix(line, "CA fingerprint:"))
		}
		if strings.HasPrefix(line, "Noise fingerprint:") {
			noise = strings.TrimSpace(strings.TrimPrefix(line, "Noise fingerprint:"))
		}
	}
	if ca == "" || noise == "" {
		t.Fatalf("could not parse fingerprints from init output:\n%s", out)
	}
	return ca, noise
}

// startSnifferFront models a TLS-terminating proxy (Cloudflare orange-cloud /
// nginx proxy_pass): one port; first byte 0x16 → terminate
// TLS with a self-signed cert then pipe cleartext to the app; anything else
// → pipe cleartext as-is. The front never parses HTTP — a byte hose.
// listenAddr is where the front binds — a loopback alias sharing the app's
// port number (one-port model, both must be the same number); appAddr is the
// daemon behind it. Skips when the alias address is not bindable (Windows).
func startSnifferFront(t *testing.T, listenAddr, appAddr string) {
	t.Helper()
	cert := selfSignedLeaf(t)
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Skipf("front listen %s: %v", listenAddr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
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
				var front net.Conn = &bufOneConn{Conn: c, r: br}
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
}

// bufOneConn continues reading from a bufio.Reader holding peeked bytes.
type bufOneConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufOneConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// selfSignedLeaf is a throwaway TLS identity — the proxy's own cert, not
// our CA.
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
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// startServerFronted runs vpsctld behind a TLS-terminating front that shares
// the app's port number on a second loopback address: the daemon binds
// 127.0.0.1:appPort, the front listens on 127.0.0.2:appPort and pipes to it
// the Cloudflare shape: TLS identity at the enrolled address always fails,
// cleartext wsn is the only way through.
func startServerFronted(t *testing.T) *server {
	t.Helper()
	bin := buildBinaries(t)
	appPort := freePort(t)
	startSnifferFront(t,
		net.JoinHostPort("127.0.0.2", strconv.Itoa(appPort)),
		net.JoinHostPort("127.0.0.1", strconv.Itoa(appPort)))

	dataDir := filepath.Join(t.TempDir(), "server")
	enrollPath := filepath.Join(t.TempDir(), "client.enroll")
	initIn := strings.NewReader(connPass + "\n" + connPass + "\n")
	initOut := &bytes.Buffer{}
	initCmd := exec.Command(bin.vpsctld, "init",
		"--data-dir", dataDir,
		"--host", "127.0.0.2",
		"--port", strconv.Itoa(appPort),
		"--bind", "127.0.0.1",
		// The front terminates TLS, so tcp (the default mandate) can never
		// authenticate there: the server must mandate wsn, the only
		// transport whose Noise identity survives the front.
		"--protocol", "wsn",
		"--out", enrollPath,
	)
	initCmd.Stdin = initIn
	initCmd.Stdout = initOut
	initCmd.Stderr = initOut
	if err := initCmd.Run(); err != nil {
		t.Fatalf("vpsctld init: %v\n%s", err, initOut.String())
	}
	caFP, noiseFP := parseFingerprints(t, initOut.String())

	srv := &server{
		dataDir: dataDir,
		tcpPort: appPort,
		enroll:  enrollPath,
		caFP:    caFP,
		noiseFP: noiseFP,
	}
	srv.cmd = exec.Command(bin.vpsctld, "server", "--data-dir", dataDir)
	srv.cmd.Stdout = os.Stderr
	srv.cmd.Stderr = os.Stderr
	if err := srv.cmd.Start(); err != nil {
		t.Fatalf("start vpsctld: %v", err)
	}
	waitReady(t, appPort)
	srv.stop = stopFunc(srv.cmd)
	t.Cleanup(srv.stop)
	return srv
}
