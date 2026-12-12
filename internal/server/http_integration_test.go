package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpscontroller/internal/client"
	"vpscontroller/internal/protocol"
)

// testHTTP posts one raw one-shot body without env-proxy interference.
func testHTTP(t *testing.T, addr, path string, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func testOpID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func TestHTTPRunEcho(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	var out bytes.Buffer
	code, err := client.RunHTTP(testCtx(t), p, f.verifier, "echo http-ok", &out)
	if err != nil {
		t.Fatalf("RunHTTP: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if out.String() != "http-ok\n" {
		t.Fatalf("stdout = %q", out.String())
	}
}

func TestHTTPWireIsSealed(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	body, _, err := client.BuildHTTPBody(p, f.verifier, protocol.Hello{
		Session: "run", OpID: testOpID(t), Ts: time.Now().Unix(), Cmd: "echo http-ok",
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("echo http-ok")) {
		t.Fatal("command plaintext visible in request body")
	}
	if bytes.Contains(body, []byte(f.verifier)) {
		t.Fatal("verifier visible in request body")
	}
}

func TestHTTPReplayRejected(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	marker := filepath.Join(t.TempDir(), "marker")
	body, finish, err := client.BuildHTTPBody(p, f.verifier, protocol.Hello{
		Session: "run", OpID: testOpID(t), Ts: time.Now().Unix(),
		Cmd: "echo once >> " + marker,
	})
	if err != nil {
		t.Fatal(err)
	}

	resp := testHTTP(t, f.addr, "/", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first POST = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()

	// byte-identical replay → seen-cache, plain 409, no execution
	resp = testHTTP(t, f.addr, "/", body)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("replay POST = %d, want 409", resp.StatusCode)
	}
	resp.Body.Close()
	if n := countLines(t, marker); n != 1 {
		t.Fatalf("marker lines = %d, want 1", n)
	}

	// simulate seen-TTL expiry: the byte-identical msg1 now reaches the op
	// cache, which rejects it on the recorded msg1 hash (spec §5.9 layer 2)
	f.core.seen = newSeenCache(1024, 2*time.Minute)
	resp = testHTTP(t, f.addr, "/", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-TTL replay POST = %d, want 200 (frame error)", resp.StatusCode)
	}
	plaintext, err := finish(readAll(t, resp))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plaintext, []byte("authentication failed")) {
		t.Fatal("post-TTL replay must fail on msg1 hash")
	}
	if n := countLines(t, marker); n != 1 {
		t.Fatalf("marker lines after replay = %d, want 1", n)
	}
}

func TestHTTPRetryServedFromCache(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	marker := filepath.Join(t.TempDir(), "marker")
	op := testOpID(t)
	cmd := "echo once; echo x >> " + marker

	// two fresh presentations of the same op_id (lost-response retry)
	body1, _, err := client.BuildHTTPBody(p, f.verifier, protocol.Hello{
		Session: "run", OpID: op, Ts: time.Now().Unix(), Cmd: cmd,
	})
	if err != nil {
		t.Fatal(err)
	}
	body2, finish, err := client.BuildHTTPBody(p, f.verifier, protocol.Hello{
		Session: "run", OpID: op, Ts: time.Now().Unix(), Cmd: cmd,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(body1, body2) {
		t.Fatal("two one-shot bodies must differ (fresh ephemerals)")
	}

	resp := testHTTP(t, f.addr, "/", body1)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first POST = %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = testHTTP(t, f.addr, "/", body2)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retry POST = %d", resp.StatusCode)
	}
	frames, err := finish(readAll(t, resp))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(frames, []byte("authentication failed")) {
		t.Fatalf("retry rejected: %s", frames)
	}
	if !bytes.Contains(frames, []byte("once")) {
		t.Fatalf("retry must replay the first response: %s", frames)
	}
	if n := countLines(t, marker); n != 1 {
		t.Fatalf("marker lines = %d, want 1 (retry must not re-execute)", n)
	}
}

func TestHTTPWrongVerifierRejected(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	body, _, err := client.BuildHTTPBody(p, bytes.Repeat([]byte{0x00}, 32), protocol.Hello{
		Session: "run", OpID: testOpID(t), Ts: time.Now().Unix(), Cmd: "echo nope",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := testHTTP(t, f.addr, "/", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong verifier = %d, want 401", resp.StatusCode)
	}
	if !strings.Contains(string(readAll(t, resp)), "authentication failed") {
		t.Fatal("401 must say authentication failed")
	}
}

func TestHTTPShellNotAllowed(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	body, finish, err := client.BuildHTTPBody(p, f.verifier, protocol.Hello{
		Session: "shell", OpID: testOpID(t), Ts: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := testHTTP(t, f.addr, "/", body)
	defer resp.Body.Close()
	frames, err := finish(readAll(t, resp))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(frames, []byte("shell not allowed")) {
		t.Fatalf("shell hello must be refused: %s", frames)
	}
}

func TestHTTPStaleHelloRejected(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	body, finish, err := client.BuildHTTPBody(p, f.verifier, protocol.Hello{
		Session: "run", OpID: testOpID(t), Ts: time.Now().Add(-time.Hour).Unix(), Cmd: "echo nope",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := testHTTP(t, f.addr, "/", body)
	defer resp.Body.Close()
	frames, err := finish(readAll(t, resp))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(frames, []byte("stale request")) {
		t.Fatalf("stale hello must be refused: %s", frames)
	}
}

func TestHTTPResponseBufferCap(t *testing.T) {
	var rc respConn
	if _, err := rc.Write(make([]byte, maxHTTPResponse)); err != nil {
		t.Fatalf("exact cap rejected: %v", err)
	}
	if _, err := rc.Write([]byte{0}); err == nil {
		t.Fatal("overflow accepted")
	}
}

func TestHTTPOversizedBodyRejected(t *testing.T) {
	f := startMux(t)
	body := bytes.Repeat([]byte{'A'}, maxHTTPBody+1)
	resp := testHTTP(t, f.addr, "/", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", resp.StatusCode)
	}
}

// S2: while every pre-auth slot is held by in-flight garbage bodies, a
// further POST is rejected (503) BEFORE its body is read — aggregate
// unauthenticated buffering stays bounded no matter how many peers
// probe at once. The probe body here is never consumed (serveHTTPClear
// returns before ReadAll); the slot is then released and a normal
// rejection path (400 on garbage) works again.
func TestHTTPPreAuthSemaphoreBoundsBuffering(t *testing.T) {
	f := startMux(t)
	core := f.core

	// Hold all slots with garbage in flight.
	var releases []func()
	for i := 0; i < maxPreAuthHTTP; i++ {
		rel, ok := core.acquirePreAuth()
		if !ok {
			t.Fatalf("slot %d refused while filling", i)
		}
		releases = append(releases, rel)
	}
	if _, ok := core.acquirePreAuth(); ok {
		t.Fatal("slot granted beyond maxPreAuthHTTP")
	}

	// A probe now gets 503 without its body being read/authenticated.
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte("garbage")))
	rec := httptest.NewRecorder()
	core.serveHTTPClear(context.Background(), rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated probe = %d, want 503", rec.Code)
	}

	// Freeing one slot restores the ordinary path: garbage reaches the
	// handshake split and is rejected as a bad request (400), proving
	// the semaphore (not some other gate) caused the 503.
	releases[0]()
	releases = releases[1:]
	defer func() {
		for _, rel := range releases {
			rel()
		}
	}()
	req2 := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte("garbage")))
	rec2 := httptest.NewRecorder()
	core.serveHTTPClear(context.Background(), rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("after release = %d, want 400 (normal garbage rejection)", rec2.Code)
	}
}

func TestHTTPPathAndMethodRejected(t *testing.T) {
	f := startMux(t)
	req, err := http.NewRequest(http.MethodGet, "http://"+f.addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET / = %d, want 404", resp.StatusCode)
	}

	resp = testHTTP(t, f.addr, "/exec", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		// nil body fails frame parse with 400 — path itself must pass the
		// router: /exec with garbage is a 400, not a 404.
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /exec nil body = %d, want 400 (not 404)", resp.StatusCode)
		}
	}
}

func TestHTTPBranchIsolation(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")

	var out bytes.Buffer
	if _, err := client.RunHTTP(testCtx(t), p, f.verifier, "echo http-1", &out); err != nil {
		t.Fatalf("RunHTTP: %v", err)
	}
	out.Reset()
	if _, err := client.RunOnce(testCtx(t), p, f.verifier, "echo tcp-ok", &out); err != nil {
		t.Fatalf("RunOnce after HTTP: %v", err)
	}
	if out.String() != "tcp-ok\n" {
		t.Fatalf("TLS stdout = %q", out.String())
	}
	out.Reset()
	if _, err := client.RunHTTP(testCtx(t), p, f.verifier, "echo http-2", &out); err != nil {
		t.Fatalf("RunHTTP after TLS: %v", err)
	}
	if out.String() != "http-2\n" {
		t.Fatalf("second HTTP stdout = %q", out.String())
	}
}

// H4: the old server-wide Read/WriteTimeout (30s from connection start)
// aborted long one-shot operations. With the phase deadlines shrunk to
// 200ms, a 1s command must still complete: deadlines are cleared while
// the operation runs and re-armed only for the reply write.
func TestHTTPLongOpSurvivesPhaseDeadlines(t *testing.T) {
	oldBody, oldWrite := oneShotBodyTimeout, oneShotWriteTimeout
	t.Cleanup(func() { oneShotBodyTimeout, oneShotWriteTimeout = oldBody, oldWrite })
	oneShotBodyTimeout, oneShotWriteTimeout = 200*time.Millisecond, 200*time.Millisecond

	f := startMux(t)
	p := f.enroll("laptop")
	var out bytes.Buffer
	code, err := client.RunHTTP(testCtx(t), p, f.verifier, "sleep 1; echo long-ok", &out)
	if err != nil {
		t.Fatalf("long RunHTTP: %v", err)
	}
	if code != 0 || out.String() != "long-ok\n" {
		t.Fatalf("long RunHTTP: code=%d out=%q, want 0/long-ok", code, out.String())
	}
}

// A client disconnect must cancel the one-shot command server-side:
// cancelling the request context closes the connection, net/http
// cancels r.Context(), and serveHTTPClear's merged op context kills
// the command well before its sleep would finish and touch the marker.
func TestHTTPDisconnectCancelsCommand(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	marker := filepath.Join(t.TempDir(), "marker")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		_, err := client.RunHTTP(ctx, p, f.verifier, "sleep 2; touch "+marker, &out)
		done <- err
	}()
	// Let the request reach the server and start the command, then go away.
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunHTTP did not return after cancel")
	}
	// Poll past the point the sleep would have completed: the marker
	// must never appear because the command was killed on disconnect.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("command completed despite client disconnect")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// trickleReader drips its bytes a few at a time with a delay between
// reads: gaps under the (shrunk) idle timeout, total duration over it.
type trickleReader struct {
	b     []byte
	off   int
	chunk int
	delay time.Duration
}

func (r *trickleReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, io.EOF
	}
	time.Sleep(r.delay)
	n := min(r.chunk, len(r.b)-r.off)
	n = min(n, len(p))
	copy(p, r.b[r.off:r.off+n])
	r.off += n
	return n, nil
}

// The one-shot body deadline is an IDLE deadline: resettingReader re-arms
// it on every successful read, so a body that keeps arriving (gaps under
// oneShotBodyTimeout) completes even when its total transfer time far
// exceeds the timeout — where an absolute deadline killed it at 30s. A
// true stall (no progress) still expires via the initial arming.
func TestHTTPBodyIdleDeadlineResetsOnProgress(t *testing.T) {
	oldBody := oneShotBodyTimeout
	t.Cleanup(func() { oneShotBodyTimeout = oldBody })
	oneShotBodyTimeout = 150 * time.Millisecond

	f := startMux(t)
	p := f.enroll("laptop")
	body, finish, err := client.BuildHTTPBody(p, f.verifier, protocol.Hello{
		Session: "run", OpID: testOpID(t), Ts: time.Now().Unix(), Cmd: "echo trickle-ok",
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+f.addr+"/",
		&trickleReader{b: body, chunk: 8, delay: 40 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("trickle body = %d, want 200 (idle deadline must reset on progress)", resp.StatusCode)
	}
	frames, err := finish(readAll(t, resp))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(frames, []byte("trickle-ok")) {
		t.Fatalf("trickle reply frames = %q, want trickle-ok", frames)
	}
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return strings.Count(string(b), "\n")
}

func readAll(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
