package browsertls

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func httpsMessage(t *testing.T, name string, priority uint16, params []dnsmessage.SVCParam, ttl uint32) []byte {
	t.Helper()
	n, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatal(err)
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET, TTL: ttl},
			Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
				Priority: priority,
				Target:   n,
				Params:   params,
			}},
		}},
	}
	packed, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

func dohServer(t *testing.T, body []byte, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("DoH method = %s, want POST", r.Method)
		}
		if got := r.Header.Get("Content-Type"); got != "application/dns-message" {
			t.Errorf("Content-Type = %q, want application/dns-message", got)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// useDoH points the package at test servers for the duration of one test.
func useDoH(t *testing.T, servers ...*httptest.Server) {
	t.Helper()
	oldEndpoints, oldClient := dohEndpoints, dohHTTPClient
	t.Cleanup(func() {
		dohEndpoints, dohHTTPClient = oldEndpoints, oldClient
	})
	dohEndpoints = nil
	for _, srv := range servers {
		dohEndpoints = append(dohEndpoints, srv.URL)
	}
	if len(servers) > 0 {
		dohHTTPClient = servers[0].Client()
	}
}

func TestLookupHTTPSECH(t *testing.T) {
	want := []byte{0xfe, 0x0d, 0x01, 0x02}
	body := httpsMessage(t, "example.com.", 1, []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamECH, Value: want}}, 300)
	useDoH(t, dohServer(t, body, http.StatusOK))

	cfg, ttl, err := LookupHTTPSECH(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cfg, want) {
		t.Fatalf("cfg = %x, want %x", cfg, want)
	}
	if ttl != 300*time.Second {
		t.Fatalf("ttl = %v, want 300s", ttl)
	}
}

func TestLookupHTTPSECHNoRecord(t *testing.T) {
	body := httpsMessage(t, "example.com.", 1, nil, 300)
	useDoH(t, dohServer(t, body, http.StatusOK))

	cfg, ttl, err := LookupHTTPSECH(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if cfg != nil || ttl != 0 {
		t.Fatalf("cfg/ttl = %x/%v, want nil/0", cfg, ttl)
	}
}

func TestLookupHTTPSECHAliasModeIgnored(t *testing.T) {
	body := httpsMessage(t, "example.com.", 0, []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamECH, Value: []byte{1}}}, 300)
	useDoH(t, dohServer(t, body, http.StatusOK))

	cfg, _, err := LookupHTTPSECH(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if cfg != nil {
		t.Fatalf("alias-mode cfg = %x, want nil", cfg)
	}
}

func TestLookupHTTPSECHMalformedAnswer(t *testing.T) {
	useDoH(t, dohServer(t, []byte("not a dns message"), http.StatusOK))
	if _, _, err := LookupHTTPSECH(context.Background(), "example.com"); err == nil {
		t.Fatal("malformed answer accepted")
	}
}

func TestLookupHTTPSECHHTTPError(t *testing.T) {
	useDoH(t, dohServer(t, nil, http.StatusInternalServerError))
	if _, _, err := LookupHTTPSECH(context.Background(), "example.com"); err == nil {
		t.Fatal("HTTP 500 accepted")
	}
}

func TestLookupHTTPSECHFallsBackToSecondResolver(t *testing.T) {
	want := []byte{0xaa}
	body := httpsMessage(t, "example.com.", 1, []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamECH, Value: want}}, 60)
	first := dohServer(t, nil, http.StatusInternalServerError)
	second := dohServer(t, body, http.StatusOK)
	useDoH(t, first, second)

	cfg, _, err := LookupHTTPSECH(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cfg, want) {
		t.Fatalf("cfg = %x, want %x", cfg, want)
	}
}
