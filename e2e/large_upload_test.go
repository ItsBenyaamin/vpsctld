package e2e

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A large upload must stream over every carriage: a hang here is the
// "upload stops halfway" report. The matrix only moves a few bytes, so the
// per-chunk write path (noise framing → ws message) never gets exercised.
func TestE2ELargeUpload(t *testing.T) {
	if testing.Short() {
		t.Skip("large upload")
	}
	srv := startServer(t)
	cfgDir := t.TempDir()
	setupClient(t, srv, cfgDir, "bigdev", srv.caFP)

	payload := bytes.Repeat([]byte("0123456789abcdef"), 256<<10) // 4 MiB
	local := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(local, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"tcp", "ws", "grpc", "wsn"} {
		t.Run(proto, func(t *testing.T) {
			remote := "/tmp/vpsctl-e2e-big-" + proto + ".bin"
			out, code := runClient(t, cfgDir, "put", "--profile", "bigdev", "--protocol", proto, local, remote)
			if code != 0 {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			got, err := os.ReadFile(remote)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("round trip mismatch: got %d bytes", len(got))
			}
			_ = os.Remove(remote)
		})
	}
}

// delayFront models the real client link: a byte hose with a per-direction
// delay (the deployed VPS is ~200 ms away). It exists to prove a large upload
// does not depend on the link being fast; a stall here would be our bug.
func delayFront(t *testing.T, listenAddr, appAddr string, delay time.Duration) {
	t.Helper()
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
				up, err := net.Dial("tcp", appAddr)
				if err != nil {
					return
				}
				defer up.Close()
				go pipeDelayed(up, c, delay)
				pipeDelayed(c, up, delay)
			}(c)
		}
	}()
}

// pipeDelayed copies src→dst, sleeping delay before each chunk. A read error
// half-closes dst so the peer still sees EOF (the front must never wedge the
// session it carries).
func pipeDelayed(dst, src net.Conn, delay time.Duration) {
	buf := make([]byte, 16<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			time.Sleep(delay)
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if c, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = c.CloseWrite()
			} else {
				_ = dst.Close()
			}
			_, _ = io.Copy(io.Discard, src)
			return
		}
	}
}

// A 4 MiB upload over a long-haul link (100 ms each way) must still finish:
// the deployed "upload stops halfway" report came from exactly such a path.
func TestE2ELargeUploadSlowLink(t *testing.T) {
	if testing.Short() {
		t.Skip("large upload")
	}
	bin := buildBinaries(t)
	appPort := freePort(t)
	// The front owns the enrolled address (127.0.0.2) and the daemon binds
	// loopback: every byte the client sends crosses the delayed hose.
	delayFront(t,
		net.JoinHostPort("127.0.0.2", itoa(appPort)),
		net.JoinHostPort("127.0.0.1", itoa(appPort)),
		100*time.Millisecond)

	dataDir := filepath.Join(t.TempDir(), "server")
	enrollPath := filepath.Join(t.TempDir(), "client.enroll")
	initIn := strings.NewReader(connPass + "\n" + connPass + "\n")
	initOut := &bytes.Buffer{}
	initCmd := exec.Command(bin.vpsctld, "init",
		"--data-dir", dataDir,
		"--host", "127.0.0.2",
		"--port", itoa(appPort),
		"--bind", "127.0.0.1",
		"--out", enrollPath,
	)
	initCmd.Stdin = initIn
	initCmd.Stdout = initOut
	initCmd.Stderr = initOut
	if err := initCmd.Run(); err != nil {
		t.Fatalf("vpsctld init: %v\n%s", err, initOut.String())
	}
	caFP, noiseFP := parseFingerprints(t, initOut.String())
	srv := &server{dataDir: dataDir, tcpPort: appPort, enroll: enrollPath, caFP: caFP, noiseFP: noiseFP}
	srv.cmd = exec.Command(bin.vpsctld, "server", "--data-dir", dataDir)
	srv.cmd.Stdout = os.Stderr
	srv.cmd.Stderr = os.Stderr
	if err := srv.cmd.Start(); err != nil {
		t.Fatalf("start vpsctld: %v", err)
	}
	waitReady(t, appPort)
	srv.stop = stopFunc(srv.cmd)
	t.Cleanup(srv.stop)

	cfgDir := t.TempDir()
	setupClient(t, srv, cfgDir, "slowdev", caFP)

	payload := bytes.Repeat([]byte("abcdefghijklmnop"), 256<<10) // 4 MiB
	local := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(local, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"wsn"} {
		t.Run(proto, func(t *testing.T) {
			remote := "/tmp/vpsctl-e2e-slow-" + proto + ".bin"
			out, code := runClient(t, cfgDir, "put", "--profile", "slowdev", "--protocol", proto, local, remote)
			if code != 0 {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			got, err := os.ReadFile(remote)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("round trip mismatch: got %d bytes", len(got))
			}
			_ = os.Remove(remote)
		})
	}
}

func itoa(n int) string {
	const digits = "0123456789"
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = digits[n%10]
		n /= 10
	}
	return string(b[i:])
}
