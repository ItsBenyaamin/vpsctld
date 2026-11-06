package e2e

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestE2EHardenedFraming pins both halves of the hf1 contract end to end: a
// hardened daemon switches the session on the transports that can supply a
// channel binding (tcp, wsn), the client can prove that it did
// (VPSCTL_DEBUG=1 prints the confirmation), and a transport without a
// binding (ws) stays on the legacy wire instead of desynchronising.
func TestE2EHardenedFraming(t *testing.T) {
	const debugEnv = "VPSCTL_DEBUG=1"
	const marker = "hardened framing hf1 active"

	hardened := startServerInit(t, "--hardened")
	cfgDir := filepath.Join(t.TempDir(), "client")
	setupClient(t, hardened, cfgDir, "hfdev", hardened.caFP)

	for _, proto := range []string{"tcp", "wsn", "ws"} {
		t.Run("run/"+proto, func(t *testing.T) {
			out, code := runClientEnv(t, cfgDir, []string{debugEnv},
				"run", "--profile", "hfdev", "--protocol", proto, "--", "echo hf1-run-ok")
			if code != 0 {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			if !strings.Contains(out, "hf1-run-ok") {
				t.Fatalf("command did not run, output:\n%s", out)
			}
			want := proto != "ws" // ws has no binding on either end
			if got := strings.Contains(out, marker); got != want {
				t.Fatalf("hardened confirmation = %v, want %v, output:\n%s", got, want, out)
			}
		})
	}

	// Bulk data crosses the hardened framing path intact in both directions
	// (the switch happens mid-stream, right after the Ack, so a wrong offset
	// shows up here). Each codec gets its own directional keys, so a get must
	// be exercised too, not just the put.
	payload := bytes.Repeat([]byte("hardened-payload-"), 64<<10) // 1 MiB
	local := filepath.Join(t.TempDir(), "hf.bin")
	if err := os.WriteFile(local, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"tcp", "wsn"} {
		t.Run("bulk/"+proto, func(t *testing.T) {
			remote := "/tmp/vpsctl-e2e-hf-" + proto + ".bin"
			out, code := runClientEnv(t, cfgDir, []string{debugEnv},
				"put", "--profile", "hfdev", "--protocol", proto, local, remote)
			if code != 0 {
				t.Fatalf("hardened put exit %d, output:\n%s", code, out)
			}
			got, err := os.ReadFile(remote)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("%s hardened put mismatch: got %d bytes", proto, len(got))
			}

			back := filepath.Join(t.TempDir(), "back.bin")
			out, code = runClientEnv(t, cfgDir, []string{debugEnv},
				"get", "--profile", "hfdev", "--protocol", proto, remote, back)
			if code != 0 {
				t.Fatalf("hardened get exit %d, output:\n%s", code, out)
			}
			got, err = os.ReadFile(back)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("%s hardened get mismatch: got %d bytes", proto, len(got))
			}
			_ = os.Remove(remote)
		})
	}

	// A daemon with hardened framing off must not produce the confirmation,
	// even on a transport that could carry it.
	legacy := startServer(t)
	legacyCfg := filepath.Join(t.TempDir(), "client")
	setupClient(t, legacy, legacyCfg, "legacydev", legacy.caFP)
	out, code := runClientEnv(t, legacyCfg, []string{debugEnv},
		"run", "--profile", "legacydev", "--protocol", "tcp", "--", "echo legacy-ok")
	if code != 0 {
		t.Fatalf("legacy run exit %d, output:\n%s", code, out)
	}
	if strings.Contains(out, marker) {
		t.Fatalf("client claimed hardened framing against a legacy daemon:\n%s", out)
	}
}
