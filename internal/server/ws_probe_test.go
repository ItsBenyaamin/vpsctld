package server

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestIsWebSocketUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name       string
		method     string
		connection string
		upgrade    string
		want       bool
	}{
		{"valid", http.MethodGet, "Upgrade", "websocket", true},
		{"valid token list", http.MethodGet, "keep-alive, Upgrade", "WebSocket", true},
		{"missing connection", http.MethodGet, "", "websocket", false},
		{"wrong upgrade", http.MethodGet, "Upgrade", "h2c", false},
		{"post", http.MethodPost, "Upgrade", "websocket", false},
	} {
		r, err := http.NewRequest(tc.method, "/ws", nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.connection != "" {
			r.Header.Set("Connection", tc.connection)
		}
		if tc.upgrade != "" {
			r.Header.Set("Upgrade", tc.upgrade)
		}
		if got := isWebSocketUpgrade(r); got != tc.want {
			t.Errorf("%s: isWebSocketUpgrade = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestWSPathProbeIsNeutral404 proves a non-upgrade request to the secret path
// looks like any other missing page, on both carriages, and never emits the
// 426/Upgrade headers that would confirm the path exists.
func TestWSPathProbeIsNeutral404(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	cert, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: f.tlsClientConfig(f.caPEM, &cert)}}
	tlsBase := "https://" + net.JoinHostPort(p.Host, strconv.Itoa(p.Port))

	cases := []struct {
		name       string
		url        string
		connection string
		upgrade    string
	}{
		{"tls plain GET", tlsBase + "/ws", "", ""},
		{"tls malformed upgrade", tlsBase + "/ws", "Upgrade", "h2c"},
		{"clear plain GET", "http://" + f.addr + "/ws", "", ""},
		{"clear malformed upgrade", "http://" + f.addr + "/ws", "Upgrade", "h2c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.connection != "" {
				req.Header.Set("Connection", tc.connection)
			}
			if tc.upgrade != "" {
				req.Header.Set("Upgrade", tc.upgrade)
			}
			client := hc
			if strings.HasPrefix(tc.url, "http://") {
				client = http.DefaultClient
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET %s: %v", tc.url, err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("status = %d, want 404 (body %q)", resp.StatusCode, body)
			}
			if !strings.Contains(string(body), "404") {
				t.Fatalf("body = %q, want the neutral not-found page", body)
			}
			if got := resp.Header.Get("Upgrade"); got != "" {
				t.Fatalf("404 carried Upgrade: %q", got)
			}
			if got := resp.Header.Get("Connection"); strings.Contains(strings.ToLower(got), "upgrade") {
				t.Fatalf("404 carried Connection: %q", got)
			}
		})
	}
}
