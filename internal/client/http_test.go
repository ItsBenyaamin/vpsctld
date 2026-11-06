package client

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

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
