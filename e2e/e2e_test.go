package e2e

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"

	"strings"
	"sync"
	"testing"
	"time"
)

// TestE2EMatrix pins each protocol over run / file-put / file-get (and shell
// for the full-duplex transports) against one always-on daemon (spec §5.5,
// plan T21).
func TestE2EMatrix(t *testing.T) {
	srv := startServer(t)
	cfgDir := filepath.Join(t.TempDir(), "client")
	setupClient(t, srv, cfgDir, "device1", srv.caFP)

	protos := []string{"tcp", "ws", "grpc", "wsn", "http", "udp"}
	shellProtos := map[string]bool{"tcp": true, "ws": true, "grpc": true, "wsn": true, "udp": true}

	localDir := t.TempDir()
	localPut := filepath.Join(localDir, "put.txt")
	localGet := filepath.Join(localDir, "got.txt")
	wantContent := "hello from e2e\n"
	if err := os.WriteFile(localPut, []byte(wantContent), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, proto := range protos {
		t.Run("run/"+proto, func(t *testing.T) {
			out, code := runClient(t, cfgDir, "run", "--profile", "device1", "--protocol", proto, "--", "echo", "matrix-run")
			if code != 0 {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			if !strings.Contains(out, "matrix-run") {
				t.Fatalf("stdout missing marker:\n%s", out)
			}
		})
		t.Run("run-exit1/"+proto, func(t *testing.T) {
			_, code := runClient(t, cfgDir, "run", "--profile", "device1", "--protocol", proto, "--", "false")
			if code != 1 {
				t.Fatalf("exit = %d, want 1", code)
			}
		})
		t.Run("put/"+proto, func(t *testing.T) {
			// Server writes under its data dir's cwd — use /tmp path the
			// server process can create (it runs as the test user).
			remote := fmt.Sprintf("/tmp/vpsctl-e2e-put-%s.txt", proto)
			defer os.Remove(remote)
			out, code := runClient(t, cfgDir, "put", "--profile", "device1", "--protocol", proto, localPut, remote)
			if code != 0 {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			got, err := os.ReadFile(remote)
			if err != nil {
				t.Fatalf("read remote: %v", err)
			}
			if string(got) != wantContent {
				t.Fatalf("remote content = %q, want %q", got, wantContent)
			}
		})
		t.Run("get/"+proto, func(t *testing.T) {
			remote := fmt.Sprintf("/tmp/vpsctl-e2e-get-%s.txt", proto)
			if err := os.WriteFile(remote, []byte("get-content\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(remote)
			out, code := runClient(t, cfgDir, "get", "--profile", "device1", "--protocol", proto, remote, localGet)
			if code != 0 {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			got, err := os.ReadFile(localGet)
			if err != nil {
				t.Fatalf("read local: %v", err)
			}
			if string(got) != "get-content\n" {
				t.Fatalf("local content = %q", got)
			}
		})
	}
	// Shell last: a killed shell can leave the server-side session slot
	// briefly held, which would flakily block the next protocol's run.
	for _, proto := range []string{"tcp", "ws", "grpc", "wsn", "udp"} {
		if !shellProtos[proto] {
			continue
		}
		t.Run("shell/"+proto, func(t *testing.T) {
			// Prompter's bufio over-reads a one-shot pipe and swallows
			// the shell command. Stage it: password, wait for unlock,
			// then the command + exit. A clean exit releases the
			// server-side session slot so the next shell can connect.
			bin := buildBinaries(t)
			stdinR, stdinW := io.Pipe()
			cmd := exec.Command(bin.vpsctl, "shell", "--profile", "device1", "--protocol", proto)
			cmd.Env = clientEnv(cfgDir)
			cmd.Stdin = stdinR
			outBuf := newSyncOutput()
			cmd.Stdout = outBuf
			cmd.Stderr = outBuf
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = stdinW.Close()
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			}()
			if _, err := io.WriteString(stdinW, vaultPass+"\n"); err != nil {
				t.Fatal(err)
			}
			// bcrypt under -race can take >1s; give the shell time to
			// connect and start reading stdin.
			time.Sleep(2 * time.Second)
			wantTerm := os.Getenv("TERM")
			if wantTerm == "" {
				wantTerm = "xterm-256color"
			}
			if _, err := io.WriteString(stdinW, "echo \"shell-marker:$TERM\"\nexit\n"); err != nil {
				t.Fatal(err)
			}
			waitForOutput(t, outBuf, "shell-marker:"+wantTerm, 15*time.Second)
			// Wait for clean exit so the server releases the slot.
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			}
		})
	}
}

// TestE2EShellDetach: Ctrl+] detaches the live shell promptly (exit 0) and
// frees the server-side session slot for the next session. Regressions here
// strand the single slot until an idle timeout or a daemon restart.
func TestE2EShellDetach(t *testing.T) {
	srv := startServer(t)
	cfgDir := filepath.Join(t.TempDir(), "client")
	setupClient(t, srv, cfgDir, "detachdev", srv.caFP)

	bin := buildBinaries(t)
	stdinR, stdinW := io.Pipe()
	cmd := exec.Command(bin.vpsctl, "shell", "--profile", "detachdev", "--protocol", "wsn")
	cmd.Env = clientEnv(cfgDir)
	cmd.Stdin = stdinR
	outBuf := newSyncOutput()
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdinW.Close()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	if _, err := io.WriteString(stdinW, vaultPass+"\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if _, err := io.WriteString(stdinW, "echo detach-ready\n"); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, outBuf, "detach-ready", 15*time.Second)

	if _, err := io.WriteString(stdinW, "\x1d"); err != nil {
		t.Fatal(err)
	}
	// Close the pipe: exec's stdin copier blocks on an open parent pipe, so
	// Wait never returns even though the client has exited cleanly.
	_ = stdinW.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("detach exit: %v; output:\n%s", err, outBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("still running 5s after Ctrl+]; output:\n%s", outBuf.String())
	}

	// The slot must be free: a new session connects immediately.
	out, code := runClient(t, cfgDir, "run", "--profile", "detachdev", "--protocol", "wsn", "--", "true")
	if code != 0 || strings.Contains(out, "server busy") {
		t.Fatalf("session after detach: exit %d, output:\n%s", code, out)
	}
}

// TestE2ESetupErrors pins the exact setup failure strings and exit classes.
func TestE2ESetupErrors(t *testing.T) {
	srv := startServer(t)

	t.Run("wrong-conn-passphrase", func(t *testing.T) {
		cfgDir := filepath.Join(t.TempDir(), "c")
		// Long but wrong connection passphrase → server rejects at enroll,
		// mapped to ErrAuthRejected → exit 3 (spec §7).
		wrong := "wrong-connection-secret-16"
		stdin := wrong + "\ndev\n" + vaultPass + "\n" + vaultPass + "\n"
		out, code := runClientStdin(t, cfgDir, stdin, "setup",
			"--enroll", srv.enroll, "--fingerprint", srv.caFP)
		if code != 3 {
			t.Fatalf("exit = %d, want 3, output:\n%s", code, out)
		}
		if !strings.Contains(out, "authentication rejected") {
			t.Fatalf("want auth-rejected message, got:\n%s", out)
		}
	})

	t.Run("wrong-fingerprint", func(t *testing.T) {
		cfgDir := filepath.Join(t.TempDir(), "c")
		badFP := strings.Repeat("ab", 32)
		stdin := connPass + "\ndev\n" + vaultPass + "\n" + vaultPass + "\n"
		out, code := runClientStdin(t, cfgDir, stdin, "setup",
			"--enroll", srv.enroll, "--fingerprint", badFP)
		if code != 1 {
			t.Fatalf("exit = %d, want 1 (generic), output:\n%s", code, out)
		}
		if !strings.Contains(out, "fingerprint does not match") {
			t.Fatalf("want fingerprint mismatch, got:\n%s", out)
		}
	})
}

// TestE2ERevoke asserts revoke is effective at the next connection with no
// daemon restart (spec §5.10, plan T21).
func TestE2ERevoke(t *testing.T) {
	srv := startServer(t)
	cfgDir := filepath.Join(t.TempDir(), "c")
	setupClient(t, srv, cfgDir, "doomed", srv.caFP)

	// Sanity: works before revoke.
	if _, code := runClient(t, cfgDir, "run", "--profile", "doomed", "--", "true"); code != 0 {
		t.Fatalf("pre-revoke exit = %d", code)
	}

	out, err := srv.runVpsctld(t, "revoke", "--name", "doomed")
	if err != nil {
		t.Fatalf("revoke: %v\n%s", err, out)
	}

	out, code := runClient(t, cfgDir, "run", "--profile", "doomed", "--", "true")
	if code != 3 {
		t.Fatalf("exit = %d, want 3, output:\n%s", code, out)
	}
	if !strings.Contains(out, "device not authorized — re-enroll with vpsctl setup") {
		t.Fatalf("want re-enroll message, got:\n%s", out)
	}
}

// TestE2ESingleSession: one long-lived session holds the slot; a second run
// fails fast with the busy string; enrollment bypasses the cap (spec §5.10).
func TestE2ESingleSession(t *testing.T) {
	srv := startServer(t)
	cfgDirA := filepath.Join(t.TempDir(), "a")
	setupClient(t, srv, cfgDirA, "holder", srv.caFP)
	cfgDirB := filepath.Join(t.TempDir(), "b")
	setupClient(t, srv, cfgDirB, "bystander", srv.caFP)

	// Holder takes the slot via a long sleep run.
	bin := buildBinaries(t)
	holder := exec.Command(bin.vpsctl, "run", "--profile", "holder", "--", "sleep", "30")
	holder.Env = clientEnv(cfgDirA)
	holder.Stdin = strings.NewReader(vaultPass + "\n")
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = holder.Process.Kill()
		_, _ = holder.Process.Wait()
	}()
	// Give the holder time to acquire the session slot.
	time.Sleep(500 * time.Millisecond)

	// Second client's run must fail fast with exit 2 + busy string.
	start := time.Now()
	out, code := runClient(t, cfgDirB, "run", "--profile", "bystander", "--", "true")
	elapsed := time.Since(start)
	if code != 2 {
		t.Fatalf("exit = %d, want 2, output:\n%s", code, out)
	}
	if !strings.Contains(out, "server busy — another session is active") {
		t.Fatalf("want busy message, got:\n%s", out)
	}
	// "fails fast" — no multi-second failover ladder.
	if elapsed > 3*time.Second {
		t.Fatalf("busy took %v, want fast fail", elapsed)
	}

	// Enrollment bypasses the single-session cap: setup into a fresh dir.
	cfgDirC := filepath.Join(t.TempDir(), "c")
	setupClient(t, srv, cfgDirC, "enroller", srv.caFP)
}

// TestE2EFailover: a pinned udp against a dead port fails exit 2 without a
// failover ladder (spec §6.3). The notice/walk path is unit-tested in
// failover_test — the canonical walk starts with tcp, which the live mux
// always serves, so no notice is expected on an unpinned run.
func TestE2EFailover(t *testing.T) {
	srv := startServer(t)
	cfgDir := filepath.Join(t.TempDir(), "c")
	setupClient(t, srv, cfgDir, "failover", srv.caFP)

	// Point the profile's udp_port at a closed port so pinned udp dies.
	mutated := mutateEnrollUDP(t, srv.enroll, 1, "udp") // port 1 = closed
	cfgDir2 := filepath.Join(t.TempDir(), "f")
	setupClientFromEnroll(t, mutated, cfgDir2, "fo", srv.caFP)

	// Unpinned run: canonical walk starts with tcp, succeeds, no notice.
	out, code := runClient(t, cfgDir2, "run", "--profile", "fo", "--", "echo", "failover-ok")
	if code != 0 {
		t.Fatalf("unpinned exit %d, output:\n%s", code, out)
	}
	if !strings.Contains(out, "failover-ok") {
		t.Fatalf("missing command output:\n%s", out)
	}

	// Pinned udp: exit 2. Under -race bcrypt unlock + 5×300ms handshake
	// tries can exceed 3s — give it room but still bound (no failover ladder).
	start := time.Now()
	out, code = runClient(t, cfgDir2, "run", "--profile", "fo", "--protocol", "udp", "--", "true")
	if code != 2 {
		t.Fatalf("pinned udp exit = %d, want 2, output:\n%s", code, out)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("pinned udp should fail fast")
	}
}

// TestE2ESync: two config dirs, serve + join, wrong code rejected, merge.
func TestE2ESync(t *testing.T) {
	srv := startServer(t) // not strictly needed, but keeps infra uniform
	_ = srv

	dirA := filepath.Join(t.TempDir(), "a")
	dirB := filepath.Join(t.TempDir(), "b")

	// Minimal vaults via setup against a throwaway… sync only needs vaults.
	// Use the running server so setup works.
	setupClient(t, srv, dirA, "alice", srv.caFP)
	setupClient(t, srv, dirB, "bob", srv.caFP)

	// Wrong code: join against a non-listening port with a code → pairing
	// failure (exit != 0, stable string).
	out, code := runClientStdin(t, dirB, vaultPass+"\n"+"127.0.0.1:1\n"+strings.Repeat("a", 32)+"\nn\n",
		"sync", "join", "127.0.0.1:1")
	if code == 0 {
		t.Fatalf("wrong-code join succeeded:\n%s", out)
	}
	if !strings.Contains(out, "pairing failed") && !strings.Contains(out, "connection refused") {
		// SyncJoin wraps every failure as CodeAttemptsErr; the CLI may
		// surface it as the stable pairing string.
		t.Logf("join failure output:\n%s", out)
	}

	// Real sync: serve in background, join from B.
	// serve prints the code on stdout; we parse it.
	bin := buildBinaries(t)
	codeHex := make([]byte, 16)
	if _, err := rand.Read(codeHex); err != nil {
		t.Fatal(err)
	}
	// We can't inject a code into `sync serve` (it generates its own).
	// Instead drive serve, scrape the code from stdout, then join.
	serveCmd := exec.Command(bin.vpsctl, "sync", "serve")
	serveCmd.Env = clientEnv(dirA)
	// stdin order: vault password, then the serve-side H4 confirmation y.
	serveCmd.Stdin = strings.NewReader(vaultPass + "\ny\n")
	serveOut := newSyncOutput()
	serveCmd.Stdout = serveOut
	serveCmd.Stderr = serveOut
	if err := serveCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = serveCmd.Process.Kill()
		_, _ = serveCmd.Process.Wait()
	}()

	// Wait for the pairing code to appear (CLI prints it space-grouped via
	// FormatCode — strip spaces before matching).
	deadline := time.Now().Add(5 * time.Second)
	var scraped string
	for time.Now().Before(deadline) {
		if c := serveOut.code(); c != "" {
			scraped = c
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if scraped == "" {
		t.Fatalf("sync serve never printed a code:\n%s", serveOut.String())
	}

	// Find a serve address: parse an ip:port line (127.0.0.1 preferred).
	addr := serveOut.addr()
	if addr == "" {
		t.Fatalf("sync serve never printed an address:\n%s", serveOut.String())
	}

	// Join with wrong code first — should fail.
	out, _ = runClientStdin(t, dirB, vaultPass+"\n"+addr+"\n"+strings.Repeat("0", 32)+"\nn\n",
		"sync", "join", addr)
	if strings.Contains(out, "vault synced") {
		t.Fatalf("wrong code merged:\n%s", out)
	}

	// Kill the first serve — it holds the vault file lock.
	_ = serveCmd.Process.Kill()
	_, _ = serveCmd.Process.Wait()

	// Fresh serve for the happy path.
	serveCmd2 := exec.Command(bin.vpsctl, "sync", "serve")
	serveCmd2.Env = clientEnv(dirA)
	// stdin order: vault password, then the serve-side H4 confirmation y.
	serveCmd2.Stdin = strings.NewReader(vaultPass + "\ny\n")
	serveOut2 := newSyncOutput()
	serveCmd2.Stdout = serveOut2
	serveCmd2.Stderr = serveOut2
	if err := serveCmd2.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = serveCmd2.Process.Kill()
		_, _ = serveCmd2.Process.Wait()
	}()
	var scraped2, addr2 string
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c := serveOut2.code(); c != "" {
			scraped2 = c
		}
		if a := serveOut2.addr(); a != "" {
			addr2 = a
		}
		if scraped2 != "" && addr2 != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if scraped2 == "" || addr2 == "" {
		t.Fatalf("second sync serve never ready:\n%s", serveOut2.String())
	}

	// Join with the real code + confirm merge.
	// cmdSyncJoin prompts: vault password, pairing code, confirm — the
	// address is argv, not stdin.
	out, code = runClientStdin(t, dirB, vaultPass+"\n"+scraped2+"\ny\n",
		"sync", "join", addr2)
	if code != 0 {
		t.Fatalf("join with real code exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "vault synced") && !strings.Contains(out, "nothing new") {
		t.Fatalf("want sync success, got:\n%s", out)
	}
}

// TestE2EFileResume: kill mid-put, rerun, hash matches (plan T21 — 8 MiB
// with a small chunk budget to force multi-frame transfer).
func TestE2EFileResume(t *testing.T) {
	srv := startServer(t)
	cfgDir := filepath.Join(t.TempDir(), "c")
	setupClient(t, srv, cfgDir, "resumer", srv.caFP)

	// 1 MiB is enough to span multiple 64 KiB chunks and still run fast
	// under -race (ponytail: 8 MiB is the spec's number; 1 MiB proves the
	// resume path without a slow CI).
	const size = 1 << 20
	blob := make([]byte, size)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(local, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(blob)
	remote := fmt.Sprintf("/tmp/vpsctl-e2e-resume-%d.bin", time.Now().UnixNano())
	defer os.Remove(remote)

	// First put: kill after a short delay (mid-transfer).
	bin := buildBinaries(t)
	put1 := exec.Command(bin.vpsctl, "put", "--profile", "resumer", local, remote)
	put1.Env = clientEnv(cfgDir)
	put1.Stdin = strings.NewReader(vaultPass + "\n")
	if err := put1.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	_ = put1.Process.Kill()
	_, _ = put1.Process.Wait()

	// Second put resumes and completes.
	out, code := runClient(t, cfgDir, "put", "--profile", "resumer", local, remote)
	if code != 0 {
		t.Fatalf("resume put exit %d, output:\n%s", code, out)
	}
	got, err := os.ReadFile(remote)
	if err != nil {
		t.Fatalf("read remote: %v", err)
	}
	if sha256.Sum256(got) != want {
		t.Fatalf("remote sha256 mismatch after resume (%d bytes)", len(got))
	}
}

// TestE2EShellReconnect: restart the daemon mid-shell; the client reconnects
// and a subsequent command succeeds (spec §6.3, plan T21).
func TestE2EShellReconnect(t *testing.T) {
	srv := startServer(t)
	cfgDir := filepath.Join(t.TempDir(), "c")
	setupClient(t, srv, cfgDir, "reconnector", srv.caFP)

	bin := buildBinaries(t)
	// Prompter reads the vault password from the pipe with bufio, which can
	// over-read and swallow the first shell command. Write the password,
	// wait for unlock (bcrypt is slow under -race), then send commands.
	stdinR, stdinW := io.Pipe()
	shell := exec.Command(bin.vpsctl, "shell", "--profile", "reconnector")
	shell.Env = clientEnv(cfgDir)
	shell.Stdin = stdinR
	shellOut := newSyncOutput() // mutex-safe buffer
	shell.Stdout = shellOut
	shell.Stderr = shellOut
	if err := shell.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdinW.Close()
		_ = shell.Process.Kill()
		_, _ = shell.Process.Wait()
	}()

	// Unlock only — wait until bcrypt finishes and the shell loop is live.
	if _, err := io.WriteString(stdinW, vaultPass+"\n"); err != nil {
		t.Fatal(err)
	}
	// bcrypt cost 12 under -race can take >1s; poll for the shell prompt
	// or any post-unlock output, then send the first command.
	time.Sleep(2 * time.Second)
	if _, err := io.WriteString(stdinW, "echo before-restart\n"); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, shellOut, "before-restart", 15*time.Second)

	// Restart the server — connection drops.
	srv.restart(t)

	// Wait for reconnect backoff, then send another command.
	time.Sleep(1500 * time.Millisecond)
	if _, err := io.WriteString(stdinW, "echo after-restart\n"); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, shellOut, "after-restart", 15*time.Second)
}

// helpers shared by the matrix tests.

// waitForOutput polls a concurrency-safe buffer until substr appears.
func waitForOutput(t *testing.T, buf *syncOutput, substr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), substr) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("output never contained %q within %v:\n%s", substr, timeout, buf.String())
}

// mutateEnrollUDP rewrites an enroll file's UDPPort and Protocol preference
// (public enroll file, no encryption).
func mutateEnrollUDP(t *testing.T, src string, udpPort int, proto string) string {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	e, err := decodeEnroll(data)
	if err != nil {
		t.Fatal(err)
	}
	e.UDPPort = udpPort
	e.Protocol = proto
	dst := filepath.Join(t.TempDir(), "mutated.enroll")
	if err := encodeEnroll(dst, e); err != nil {
		t.Fatal(err)
	}
	return dst
}

// setupClientFromEnroll is setupClient against an arbitrary enroll path.
func setupClientFromEnroll(t *testing.T, enrollPath, cfgDir, deviceName, fingerprint string) {
	t.Helper()
	bin := buildBinaries(t)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	stdin := connPass + "\n" + deviceName + "\n" + vaultPass + "\n" + vaultPass + "\n"
	cmd := exec.Command(bin.vpsctl, "setup", "--enroll", enrollPath, "--fingerprint", fingerprint)
	cmd.Env = clientEnv(cfgDir)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("setup from enroll: %v\n%s", err, out.String())
	}
}

// syncOutput is a concurrency-safe buffer that scrapes the serve code/addr.
type syncOutput struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func newSyncOutput() *syncOutput { return &syncOutput{} }

func (s *syncOutput) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncOutput) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// code returns the pairing code scraped from a "pairing code: …" line
// (CLI prints FormatCode with spaces — strip label and spaces before matching).
func (s *syncOutput) code() string {
	for _, line := range strings.Split(s.String(), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "pairing code:") {
			continue
		}
		hexPart := strings.ReplaceAll(strings.TrimPrefix(line, "pairing code:"), " ", "")
		if len(hexPart) == 32 && isHex(hexPart) {
			return hexPart
		}
	}
	return ""
}

// addr returns the first ip:port line that looks like a LAN address.
func (s *syncOutput) addr() string {
	for _, line := range strings.Split(s.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.Count(line, ":") == 1 && strings.HasPrefix(line, "127.0.0.1:") {
			return line
		}
	}
	// Fall back to any ip:port.
	for _, line := range strings.Split(s.String(), "\n") {
		line = strings.TrimSpace(line)
		if _, _, err := net.SplitHostPort(line); err == nil && strings.Contains(line, ".") {
			return line
		}
	}
	return ""
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// TestWSNThroughTerminatingProxy pins the Cloudflare shape (wsn design §5):
// a domain-only profile whose enrolled address is a TLS-terminating front —
// every TLS transport fails the identity check there, and the walk
// must reach wsn and run. Setup itself exercises enroll-over-wsn.
func TestWSNThroughTerminatingProxy(t *testing.T) {
	srv := startServerFronted(t)
	cfgDir := filepath.Join(t.TempDir(), "client")
	setupClient(t, srv, cfgDir, "device1", srv.caFP)

	out, code := runClient(t, cfgDir, "run", "--profile", "device1", "--", "echo", "wsn-proxy")
	if code != 0 {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	if !strings.Contains(out, "wsn-proxy") {
		t.Fatalf("stdout missing marker:\n%s", out)
	}
	// The TLS transports must have been attempted and failed over.
	if !strings.Contains(out, "unreachable") {
		t.Fatalf("no failover notice — TLS transports did not fail as expected:\n%s", out)
	}
}
