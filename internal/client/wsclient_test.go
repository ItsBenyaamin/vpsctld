package client

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"vpscontroller/internal/client/browsertls"
)

func TestWSRequestHeadersAreBrowserShaped(t *testing.T) {
	h := wsRequestHeaders(wsClientOptions{Identity: "example.com"})
	if got := h.Get("User-Agent"); got != chromeUA {
		t.Fatalf("User-Agent = %q, want Chrome UA", got)
	}
	if got := h.Get("User-Agent"); strings.HasPrefix(got, "Go-http-client") {
		t.Fatal("User-Agent still identifies Go")
	}
	for _, key := range []string{"Accept-Language", "Cache-Control", "Pragma", "Accept-Encoding", "Sec-WebSocket-Extensions"} {
		if h.Get(key) == "" {
			t.Errorf("%s is missing from the upgrade headers", key)
		}
	}
	if got := h.Get("Origin"); got != "" {
		t.Fatalf("plain ws Origin = %q, want none", got)
	}
}

func TestWSRequestHeadersOriginOnlyOnDNSNoise(t *testing.T) {
	h := wsRequestHeaders(wsClientOptions{Identity: "example.com", Noise: true})
	if got := h.Get("Origin"); got != "https://example.com" {
		t.Fatalf("noise Origin = %q, want https://example.com", got)
	}
	h = wsRequestHeaders(wsClientOptions{Identity: "203.0.113.7", Noise: true})
	if got := h.Get("Origin"); got != "" {
		t.Fatalf("IP noise Origin = %q, want none", got)
	}
}

func TestWSHostIsIdentity(t *testing.T) {
	o := wsClientOptions{Identity: "example.com"}
	if got := wsHost(o); got != "example.com" {
		t.Fatalf("wsHost = %q, want the identity", got)
	}
}

func TestBrowserECHModeMapping(t *testing.T) {
	for _, tc := range []struct {
		in   ECHMode
		want browsertls.ECHMode
	}{
		{ECHAuto, browsertls.ECHAuto},
		{ECHOn, browsertls.ECHOn},
		{ECHOff, browsertls.ECHOff},
	} {
		if got := browserECHMode(tc.in); got != tc.want {
			t.Errorf("browserECHMode(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestWSHTTPClientPolicy(t *testing.T) {
	t.Cleanup(func() { SetPolicy(Policy{}) })

	SetPolicy(Policy{TLS: TLSProfileNative})
	hc, err := newWSHTTPClient(wsClientOptions{Identity: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := hc.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.DialTLSContext != nil {
		t.Fatalf("native policy transport = %#v, want TLSClientConfig with stdlib dial", hc.Transport)
	}

	SetPolicy(Policy{TLS: TLSProfileAuto})
	hc, err = newWSHTTPClient(wsClientOptions{Identity: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok = hc.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig != nil || tr.DialTLSContext == nil {
		t.Fatalf("auto policy transport = %#v, want browser dial", hc.Transport)
	}

	// An IP identity keeps the standard library even under the browser
	// policy: uTLS applies only where a DNS certificate identity exists.
	hc, err = newWSHTTPClient(wsClientOptions{Identity: "203.0.113.7"})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok = hc.Transport.(*http.Transport)
	if !ok || tr.DialTLSContext != nil {
		t.Fatalf("IP transport = %#v, want stdlib dial", hc.Transport)
	}
}

// startWSFront runs a local TLS WebSocket server that records what the
// upgrade looked like, including the negotiated ALPN.
func startWSFront(t *testing.T, accept *websocket.AcceptOptions) (*httptest.Server, <-chan *http.Request, <-chan string) {
	t.Helper()
	reqs := make(chan *http.Request, 4)
	alpn := make(chan string, 4)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case reqs <- r.Clone(r.Context()):
		default:
		}
		select {
		case alpn <- r.TLS.NegotiatedProtocol:
		default:
		}
		ws, err := websocket.Accept(w, r, accept)
		if err != nil {
			return
		}
		_ = ws.CloseNow()
	}))
	srv.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, reqs, alpn
}

func testVerifyCA(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func TestWSClientSendsBrowserUpgrade(t *testing.T) {
	t.Cleanup(func() { SetPolicy(Policy{}) })
	SetPolicy(Policy{TLS: TLSProfileAuto, ECH: ECHOff})

	srv, reqs, alpn := startWSFront(t, nil)
	o := wsClientOptions{
		Identity: "example.com", // httptest's cert SAN
		VerifyCA: testVerifyCA(srv),
	}
	hc, err := newWSHTTPClient(o)
	if err != nil {
		t.Fatal(err)
	}
	url := "wss" + strings.TrimPrefix(srv.URL, "https") // wss://127.0.0.1:port
	wc, _, err := websocket.Dial(context.Background(), url, &websocket.DialOptions{
		HTTPClient: hc,
		Host:       wsHost(o),
		HTTPHeader: wsRequestHeaders(o),
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer wc.CloseNow()

	r := <-reqs
	if r.Host != "example.com" {
		t.Fatalf("Host = %q, want the identity", r.Host)
	}
	if got := r.UserAgent(); got != chromeUA {
		t.Fatalf("User-Agent = %q, want Chrome UA", got)
	}
	if got := r.Header.Get("Origin"); got != "" {
		t.Fatalf("plain ws Origin = %q, want none", got)
	}
	if got := <-alpn; got != "http/1.1" {
		t.Fatalf("ALPN = %q, want http/1.1", got)
	}
}

func TestWSNoiseClientSendsOriginAndMarker(t *testing.T) {
	t.Cleanup(func() { SetPolicy(Policy{}) })
	SetPolicy(Policy{TLS: TLSProfileAuto, ECH: ECHOff})

	srv, reqs, _ := startWSFront(t, &websocket.AcceptOptions{InsecureSkipVerify: true})
	o := wsClientOptions{
		Identity: "example.com",
		VerifyCA: testVerifyCA(srv),
		Noise:    true,
	}
	hc, err := newWSHTTPClient(o)
	if err != nil {
		t.Fatal(err)
	}
	h := wsRequestHeaders(o)
	h.Set("Vps-Noise", "1")
	url := "wss" + strings.TrimPrefix(srv.URL, "https")
	wc, _, err := websocket.Dial(context.Background(), url, &websocket.DialOptions{
		HTTPClient: hc,
		Host:       wsHost(o),
		HTTPHeader: h,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer wc.CloseNow()

	r := <-reqs
	if got := r.Header.Get("Origin"); got != "https://example.com" {
		t.Fatalf("Origin = %q, want https://example.com", got)
	}
	if got := r.Header.Get("Vps-Noise"); got != "1" {
		t.Fatalf("Vps-Noise = %q, want 1", got)
	}
}
