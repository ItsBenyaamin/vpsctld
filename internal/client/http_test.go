package client

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flynn/noise"

	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var hit bool
	dest := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hit = true
	}))
	defer dest.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL, http.StatusFound)
	}))
	defer src.Close()

	resp, err := httpClient.Post(src.URL, "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || hit {
		t.Fatalf("status=%d followed=%v, want 302 not followed", resp.StatusCode, hit)
	}
}

// A one-shot run must mint a FRESH IK msg1 for every address it tries. The
// server's seen-cache keys on the client ephemeral, so replaying one body
// turns the failover retry into a 409 "authentication failed" — the walk
// classifies that as a wrong passphrase and stops, for a transport the first
// address never reached.
func TestHTTPRunMintsFreshHandshakePerAddress(t *testing.T) {
	var mu sync.Mutex
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, b)
		mu.Unlock()
		// Kill the connection with no response: the client sees a transport
		// error and walks on to the next address.
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
	}))
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	srvKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cliKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Two dial targets (IP first, then the domain) that both reach srv.
	p := vault.Profile{
		Host: "localhost", IP: "127.0.0.1", Port: port,
		NoiseServerPub:  srvKey.PublicKey().Bytes(),
		NoiseClientPriv: cliKey.Bytes(),
	}
	if _, err := RunHTTP(context.Background(), p, bytes.Repeat([]byte{7}, 32), "true", io.Discard); err == nil {
		t.Fatal("run must fail when every address drops the connection")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) < 2 {
		t.Fatalf("server saw %d attempt(s), want one per address", len(bodies))
	}
	distinct := 1
	for i := 1; i < len(bodies); i++ {
		if !bytes.Equal(bodies[i], bodies[0]) {
			distinct++
		}
	}
	if distinct < 2 {
		t.Fatal("every address got the same sealed body — the retry is a replay")
	}
}

// httpTestKeys generates the server/client Noise keys and verifier a
// one-shot test handler needs BEFORE the server starts (handlers run on
// other goroutines and must not race late assignments).
func httpTestKeys(t *testing.T) (*ecdh.PrivateKey, *ecdh.PrivateKey, []byte) {
	t.Helper()
	srvKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cliKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return srvKey, cliKey, bytes.Repeat([]byte{7}, 32)
}

// httpTestProfile builds a two-address profile (IP first, then domain)
// whose both legs reach the httptest server at srvURL.
func httpTestProfile(t *testing.T, srvURL string, srvKey, cliKey *ecdh.PrivateKey) vault.Profile {
	t.Helper()
	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srvURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return vault.Profile{
		Host: "localhost", IP: "127.0.0.1", Port: port,
		NoiseServerPub: srvKey.PublicKey().Bytes(), NoiseClientPriv: cliKey.Bytes(),
	}
}

// respondRunOneShot answers a sealed run body the way the real server
// branch does: open the IK handshake, then seal Ack+Stdout+Exit frames.
func respondRunOneShot(srvKey *ecdh.PrivateKey, verifier, body []byte, out string) ([]byte, error) {
	msg1, sealed, err := noiseconn.SplitHandshakeBody(body)
	if err != nil {
		return nil, err
	}
	static := &noise.DHKey{Private: srvKey.Bytes(), Public: srvKey.PublicKey().Bytes()}
	so, _, err := noiseconn.NewServerOneShot(msg1, static, verifier)
	if err != nil {
		return nil, err
	}
	if _, err := so.OpenRequest(sealed); err != nil {
		return nil, err
	}
	var frames bytes.Buffer
	fw := protocol.NewFrameWriter(&frames)
	if err := fw.Write(protocol.TypeAck, nil); err != nil {
		return nil, err
	}
	if err := fw.Write(protocol.TypeStdout, []byte(out)); err != nil {
		return nil, err
	}
	if err := fw.JSON(protocol.TypeExit, protocol.ExitMsg{Code: 0}); err != nil {
		return nil, err
	}
	return so.Respond(frames.Bytes())
}

// F1: a 200 with an unverifiable body (Noise Finish fails) from the first
// address must fail over like a non-200: the second address serves the
// real sealed reply and the run succeeds.
func TestHTTPRunFinishFailureFailsOver(t *testing.T) {
	srvKey, cliKey, verifier := httpTestKeys(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if hits.Add(1) == 1 {
			_, _ = w.Write([]byte("garbage, not a sealed msg2"))
			return
		}
		respBody, err := respondRunOneShot(srvKey, verifier, b, "http-ok\n")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(respBody)
	}))
	defer srv.Close()
	p := httpTestProfile(t, srv.URL, srvKey, cliKey)

	var out bytes.Buffer
	code, err := RunHTTP(context.Background(), p, verifier, "true", &out)
	if err != nil {
		t.Fatalf("RunHTTP: %v (first address answered 200 garbage)", err)
	}
	if code != 0 || out.String() != "http-ok\n" {
		t.Fatalf("code=%d out=%q, want 0/http-ok", code, out.String())
	}
	if hits.Load() != 2 {
		t.Fatalf("hits=%d, want one garbage attempt + one real", hits.Load())
	}
}

// F2: an address that accepts the request and stalls (never sends a
// response byte) must be abandoned at httpFirstByteTimeout and fail
// over to the next address, which serves the real reply.
func TestHTTPRunStallFailsOver(t *testing.T) {
	old := httpFirstByteTimeout
	httpFirstByteTimeout = 150 * time.Millisecond
	t.Cleanup(func() { httpFirstByteTimeout = old })

	srvKey, cliKey, verifier := httpTestKeys(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if hits.Add(1) == 1 {
			// Stall: say nothing until the client gives up on us.
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			return
		}
		respBody, err := respondRunOneShot(srvKey, verifier, b, "after-stall\n")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(respBody)
	}))
	defer srv.Close()
	p := httpTestProfile(t, srv.URL, srvKey, cliKey)

	start := time.Now()
	var out bytes.Buffer
	code, err := RunHTTP(context.Background(), p, verifier, "true", &out)
	if err != nil {
		t.Fatalf("RunHTTP: %v (first address stalled)", err)
	}
	if code != 0 || out.String() != "after-stall\n" {
		t.Fatalf("code=%d out=%q, want 0/after-stall", code, out.String())
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("failover took %v against a stalled first address, want ~%v", elapsed, httpFirstByteTimeout)
	}
}

// F1 (bulk): postOneShotBuild must run Finish inside the address walk —
// a first-attempt Finish failure reseals (fresh builder call) for the
// next address instead of surfacing the unverifiable reply.
func TestPostOneShotBuildFinishFailureFailsOver(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte("anything"))
	}))
	defer srv.Close()
	srvKey, cliKey, _ := httpTestKeys(t)
	p := httpTestProfile(t, srv.URL, srvKey, cliKey)

	var builds atomic.Int32
	build := func() ([]byte, func([]byte) ([]byte, error), error) {
		attempt := builds.Add(1) - 1
		return []byte("sealed"), func([]byte) ([]byte, error) {
			if attempt == 0 {
				return nil, errors.New("mac failure")
			}
			return []byte("frames"), nil
		}, nil
	}
	frames, err := postOneShotBuild(context.Background(), p, build)
	if err != nil {
		t.Fatalf("postOneShotBuild: %v", err)
	}
	if string(frames) != "frames" {
		t.Fatalf("frames=%q, want the second attempt's", frames)
	}
	if builds.Load() != 2 {
		t.Fatalf("builds=%d, want a fresh reseal per address", builds.Load())
	}
}

// F2 (bulk): the same first-byte bound applies on the bulk walk.
func TestPostOneShotBuildStallFailsOver(t *testing.T) {
	old := httpFirstByteTimeout
	httpFirstByteTimeout = 150 * time.Millisecond
	t.Cleanup(func() { httpFirstByteTimeout = old })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if hits.Add(1) == 1 {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			return
		}
		_, _ = w.Write([]byte("raw"))
	}))
	defer srv.Close()
	srvKey, cliKey, _ := httpTestKeys(t)
	p := httpTestProfile(t, srv.URL, srvKey, cliKey)

	build := func() ([]byte, func([]byte) ([]byte, error), error) {
		return []byte("sealed"), func([]byte) ([]byte, error) { return []byte("frames"), nil }, nil
	}
	start := time.Now()
	frames, err := postOneShotBuild(context.Background(), p, build)
	if err != nil {
		t.Fatalf("postOneShotBuild: %v (first address stalled)", err)
	}
	if string(frames) != "frames" {
		t.Fatalf("frames=%q, want frames", frames)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("failover took %v against a stalled first address", elapsed)
	}
}
