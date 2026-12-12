package server

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"vpscontroller/internal/client"
)

// TestHTTPBulkPutGet exercises the one-shot bulk transfer shape end to end
// through the mux: one sealed POST per direction, response frames in msg2
// (spec §5.6 one-shot bulk extension).
func TestHTTPBulkPutGet(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	p.DialProto = "http"

	data := make([]byte, 96<<10) // two FileChunk frames: forces offset sequencing
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "bulk-src.bin")
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(f.dir, "bulk-target.bin")
	if err := client.Put(testCtx(t), p, f.verifier, src, remote, client.TransferOptions{}); err != nil {
		t.Fatalf("bulk put: %v", err)
	}
	got, err := os.ReadFile(remote)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("staged file differs: %d bytes, want %d", len(got), len(data))
	}

	dst := filepath.Join(t.TempDir(), "bulk-dst.bin")
	if err := client.Get(testCtx(t), p, f.verifier, remote, dst, client.TransferOptions{}); err != nil {
		t.Fatalf("bulk get: %v", err)
	}
	got, err = os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("downloaded file differs: %d bytes, want %d", len(got), len(data))
	}
}

// TestHTTPBulkGetDirDestinationResumes verifies N7 end to end: a get
// into a directory destination predicts the joined file (sanitized
// Base of the remote path — the server's offer name) BEFORE sealing the
// Hello, so the existing partial there rides the Hello offset instead
// of being truncated to zero unaware.
func TestHTTPBulkGetDirDestinationResumes(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	p.DialProto = "http"

	data := make([]byte, 4096)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(f.dir, "report.bin")
	if err := os.WriteFile(remote, data, 0o600); err != nil {
		t.Fatal(err)
	}
	destDir := t.TempDir()
	partial := filepath.Join(destDir, "report.bin")
	if err := os.WriteFile(partial, data[:1000], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.Get(testCtx(t), p, f.verifier, remote, destDir, client.TransferOptions{}); err != nil {
		t.Fatalf("bulk get into dir: %v", err)
	}
	got, err := os.ReadFile(partial)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("resumed download differs: %d bytes, want %d", len(got), len(data))
	}
}

// TestHTTPBulkGetRefused verifies a get of a missing (or non-regular) source
// stays a framed transfer refusal — Error + Exit — not a hung reply.
func TestHTTPBulkGetRefused(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	p.DialProto = "http"
	dst := filepath.Join(t.TempDir(), "nope.bin")
	if err := client.Get(testCtx(t), p, f.verifier, filepath.Join(f.dir, "missing.bin"), dst, client.TransferOptions{}); err == nil {
		t.Fatal("get of a missing file must fail")
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("no file should be created for a refusal")
	}
}
