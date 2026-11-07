package server

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/coder/websocket"

	"vpscontroller/internal/config"
)

func TestOriginAllowed(t *testing.T) {
	c := &Core{cfg: &config.Server{Host: "example.com"}}
	for _, tc := range []struct {
		name   string
		origin string
		noise  bool
		want   bool
	}{
		{"empty plain", "", false, true},
		{"empty noise", "", true, true},
		{"foreign plain", "https://evil.example", false, false},
		{"matching plain", "https://example.com", false, false},
		{"foreign noise", "https://evil.example", true, false},
		{"matching noise", "https://example.com", true, true},
		{"matching case-insensitive", "HTTPS://example.com", true, true},
		{"wrong scheme", "http://example.com", true, false},
		{"subdomain", "https://www.example.com", true, false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/ws", nil)
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if got := c.originAllowed(r, tc.noise); got != tc.want {
			t.Errorf("%s: originAllowed = %v, want %v", tc.name, got, tc.want)
		}
	}

	hostless := &Core{cfg: &config.Server{}}
	r := httptest.NewRequest(http.MethodGet, "/ws", nil)
	r.Header.Set("Origin", "https://example.com")
	if hostless.originAllowed(r, true) {
		t.Error("origin accepted with no configured host")
	}
}

// TestWSNMatchingOriginAcceptedOnClear proves the cleartext wsn branch accepts
// the enrolled host's own browser-shaped Origin (old clients still send none).
func TestWSNMatchingOriginAcceptedOnClear(t *testing.T) {
	f := startMux(t)
	hdr := http.Header{"Vps-Noise": []string{"1"}, "Origin": []string{"https://127.0.0.1"}}
	wc, resp, err := websocket.Dial(testCtx(t), "ws://"+f.addr+"/ws",
		&websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		if resp != nil {
			t.Fatalf("dial with matching Origin: %v (HTTP %d)", err, resp.StatusCode)
		}
		t.Fatalf("dial with matching Origin: %v", err)
	}
	_ = wc.CloseNow()
}

// TestWSNMatchingOriginAcceptedOnTLS is the same rule on the TLS carriage the
// hardened client actually uses.
func TestWSNMatchingOriginAcceptedOnTLS(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	cert, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: f.tlsClientConfig(f.caPEM, &cert)}}
	hdr := http.Header{"Vps-Noise": []string{"1"}, "Origin": []string{"https://127.0.0.1"}}
	base := "wss://" + net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	wc, resp, err := websocket.Dial(testCtx(t), base+"/ws",
		&websocket.DialOptions{HTTPClient: hc, HTTPHeader: hdr})
	if err != nil {
		if resp != nil {
			t.Fatalf("dial with matching Origin: %v (HTTP %d)", err, resp.StatusCode)
		}
		t.Fatalf("dial with matching Origin: %v", err)
	}
	_ = wc.CloseNow()
}
