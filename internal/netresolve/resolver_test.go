package netresolve

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func resetResolver(t *testing.T) {
	t.Helper()
	oldNow, oldSystem, oldClient := now, systemLookup, testClient
	t.Cleanup(func() {
		now, systemLookup, testClient = oldNow, oldSystem, oldClient
		mu.Lock()
		active = nil
		mu.Unlock()
		cacheMu.Lock()
		cache = make(map[string]cacheEntry)
		cacheMu.Unlock()
	})
	mu.Lock()
	active = nil
	mu.Unlock()
	cacheMu.Lock()
	cache = make(map[string]cacheEntry)
	cacheMu.Unlock()
}

func aAnswer(name string, ip [4]byte, ttl uint32) dnsmessage.Resource {
	n, _ := dnsmessage.NewName(name)
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.AResource{A: ip},
	}
}

func httpsAnswer(name string, priority uint16, params []dnsmessage.SVCParam, ttl uint32) dnsmessage.Resource {
	n, _ := dnsmessage.NewName(name)
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET, TTL: ttl},
		Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
			Priority: priority,
			Target:   n,
			Params:   params,
		}},
	}
}

// dohTestServer answers A and HTTPS with the supplied resources. It counts
// requests so caching can be asserted.
func dohTestServer(t *testing.T, a, https []dnsmessage.Resource) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var count atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		var q dnsmessage.Message
		if err := q.Unpack(body); err != nil {
			t.Errorf("unpack query: %v", err)
			return
		}
		answers := a
		if len(q.Questions) == 1 && q.Questions[0].Type == dnsmessage.TypeHTTPS {
			answers = https
		}
		out := dnsmessage.Message{
			Header:    dnsmessage.Header{Response: true, RecursionAvailable: true},
			Questions: q.Questions,
			Answers:   answers,
		}
		packed, err := out.Pack()
		if err != nil {
			t.Errorf("pack answer: %v", err)
			return
		}
		_, _ = w.Write(packed)
	}))
	t.Cleanup(srv.Close)
	return srv, &count
}

func useServer(t *testing.T, srv *httptest.Server, mode Mode) {
	t.Helper()
	testClient = srv.Client()
	if err := Configure(ConfigFrom(string(mode), srv.URL, "", "", "")); err != nil {
		t.Fatalf("configure: %v", err)
	}
}

func TestConfigFromDefaults(t *testing.T) {
	c := ConfigFrom("", "", "", "", "")
	if c.Mode != ModeAuto || c.URL != DefaultURL || c.ServerName != DefaultServerName ||
		c.Host != DefaultHost || c.Bootstrap != DefaultBootstrap || c.Timeout != DefaultTimeout {
		t.Fatalf("defaults = %+v", c)
	}
}

func TestConfigFromCustomURL(t *testing.T) {
	c := ConfigFrom("doh", "https://dns.example/dns-query", "", "", "")
	if c.ServerName != "dns.example" || c.Host != "dns.example" || c.Bootstrap != "" {
		t.Fatalf("derived = %+v", c)
	}
	c = ConfigFrom("doh", "https://9.9.9.9/dns-query", "", "", "")
	if c.Bootstrap != "9.9.9.9:443" {
		t.Fatalf("bootstrap = %q", c.Bootstrap)
	}
}

func TestValidate(t *testing.T) {
	c := ConfigFrom("", "", "", "", "")
	if err := Validate(c); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	bad := c
	bad.Mode = "bogus"
	if err := Validate(bad); err == nil {
		t.Fatal("bad mode accepted")
	}
	bad = c
	bad.URL = "http://8.8.8.8/dns-query"
	if err := Validate(bad); err == nil {
		t.Fatal("plaintext DoH accepted")
	}
}

func TestLookupPrefersHTTPSHints(t *testing.T) {
	resetResolver(t)
	srv, _ := dohTestServer(t,
		[]dnsmessage.Resource{aAnswer("example.com.", [4]byte{192, 0, 2, 10}, 300)},
		[]dnsmessage.Resource{httpsAnswer("example.com.", 1, []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{198, 51, 100, 1, 198, 51, 100, 2}},
			{Key: dnsmessage.SVCParamECH, Value: []byte{0xfe, 0x0d}},
		}, 120)},
	)
	useServer(t, srv, ModeDoH)

	rec, err := Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(rec.IPv4))
	for i, ip := range rec.IPv4 {
		got[i] = ip.String()
	}
	if strings.Join(got, ",") != "198.51.100.1,198.51.100.2,192.0.2.10" {
		t.Fatalf("IPv4 order = %v", got)
	}
	if len(rec.ECH) != 2 || rec.TTL != 120*time.Second || rec.Source != "doh" {
		t.Fatalf("record = %+v", rec)
	}
}

func TestLookupAliasModeIgnored(t *testing.T) {
	resetResolver(t)
	srv, _ := dohTestServer(t, nil,
		[]dnsmessage.Resource{httpsAnswer("example.com.", 0, []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamECH, Value: []byte{1}},
		}, 300)},
	)
	useServer(t, srv, ModeDoH)

	ech, _, err := ECH(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ech != nil {
		t.Fatalf("alias-mode ECH = %x, want nil", ech)
	}
}

func TestLookupFallsBackToSystem(t *testing.T) {
	resetResolver(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	useServer(t, srv, ModeAuto)
	systemLookup = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.IPv4(203, 0, 113, 5)}, nil
	}

	rec, err := Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.IPv4) != 1 || rec.IPv4[0].String() != "203.0.113.5" {
		t.Fatalf("IPv4 = %v", rec.IPv4)
	}
	if !strings.HasPrefix(rec.Source, "system (doh failed:") {
		t.Fatalf("source = %q", rec.Source)
	}
}

func TestLookupDoHFailureIsFatal(t *testing.T) {
	resetResolver(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	useServer(t, srv, ModeDoH)
	systemLookup = func(context.Context, string, string) ([]net.IP, error) {
		t.Fatal("system resolver called in doh mode")
		return nil, nil
	}

	if _, err := Lookup(context.Background(), "example.com"); err == nil {
		t.Fatal("DoH failure was swallowed")
	}
}

func TestLookupCachesOneRoundTrip(t *testing.T) {
	resetResolver(t)
	srv, count := dohTestServer(t,
		[]dnsmessage.Resource{aAnswer("example.com.", [4]byte{192, 0, 2, 1}, 300)},
		[]dnsmessage.Resource{httpsAnswer("example.com.", 1, []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamECH, Value: []byte{1, 2, 3}},
		}, 300)},
	)
	useServer(t, srv, ModeDoH)

	for i := 0; i < 3; i++ {
		if _, err := Lookup(context.Background(), "example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if got := count.Load(); got != 2 {
		t.Fatalf("DoH requests = %d, want 2 (A + HTTPS once)", got)
	}
}

// fakeNow installs a controllable clock for cache-expiry tests.
func fakeNow(t *testing.T, start time.Time) (advance func(time.Duration), cur func() time.Time) {
	t.Helper()
	curTime := start
	now = func() time.Time { return curTime }
	return func(d time.Duration) { curTime = curTime.Add(d) }, func() time.Time { return curTime }
}

func TestLookupCacheClampsMinTTL(t *testing.T) {
	resetResolver(t)
	advance, _ := fakeNow(t, time.Unix(1_700_000_000, 0))
	srv, count := dohTestServer(t,
		[]dnsmessage.Resource{aAnswer("short.test.", [4]byte{192, 0, 2, 1}, 1)},
		[]dnsmessage.Resource{httpsAnswer("short.test.", 1, []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamECH, Value: []byte{1}},
		}, 1)},
	)
	useServer(t, srv, ModeDoH)

	if _, err := Lookup(context.Background(), "short.test"); err != nil {
		t.Fatal(err)
	}
	advance(59 * time.Second) // 1s record clamped up to 60s
	if _, err := Lookup(context.Background(), "short.test"); err != nil {
		t.Fatal(err)
	}
	if got := count.Load(); got != 2 {
		t.Fatalf("DoH requests after 59s = %d, want 2", got)
	}
	advance(2 * time.Second)
	if _, err := Lookup(context.Background(), "short.test"); err != nil {
		t.Fatal(err)
	}
	if got := count.Load(); got != 4 {
		t.Fatalf("DoH requests after 61s = %d, want 4", got)
	}
}

func TestLookupCacheClampsMaxTTL(t *testing.T) {
	resetResolver(t)
	advance, _ := fakeNow(t, time.Unix(1_700_000_000, 0))
	srv, count := dohTestServer(t,
		[]dnsmessage.Resource{aAnswer("long.test.", [4]byte{192, 0, 2, 1}, 86400)},
		nil,
	)
	useServer(t, srv, ModeDoH)

	if _, err := Lookup(context.Background(), "long.test"); err != nil {
		t.Fatal(err)
	}
	advance(3599 * time.Second) // 24h record clamped down to 1h
	if _, err := Lookup(context.Background(), "long.test"); err != nil {
		t.Fatal(err)
	}
	if got := count.Load(); got != 2 {
		t.Fatalf("DoH requests after 3599s = %d, want 2", got)
	}
	advance(2 * time.Second)
	if _, err := Lookup(context.Background(), "long.test"); err != nil {
		t.Fatal(err)
	}
	if got := count.Load(); got != 4 {
		t.Fatalf("DoH requests after 1h = %d, want 4", got)
	}
}

func TestLookupNegativeCache(t *testing.T) {
	resetResolver(t)
	advance, _ := fakeNow(t, time.Unix(1_700_000_000, 0))
	var count atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	useServer(t, srv, ModeDoH)

	if _, err := Lookup(context.Background(), "down.test"); err == nil {
		t.Fatal("DoH failure was swallowed")
	}
	advance(59 * time.Second) // failures cached for 60s
	if _, err := Lookup(context.Background(), "down.test"); err == nil {
		t.Fatal("cached DoH failure was swallowed")
	}
	if got := count.Load(); got != 2 {
		t.Fatalf("DoH requests after 59s = %d, want 2 (one A+HTTPS round)", got)
	}
	advance(2 * time.Second)
	if _, err := Lookup(context.Background(), "down.test"); err == nil {
		t.Fatal("DoH failure was swallowed")
	}
	if got := count.Load(); got != 4 {
		t.Fatalf("DoH requests after 61s = %d, want 4", got)
	}
}

func TestFirstIPv4(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		host string
		step func()
		want string
	}{
		{"ipv4 literal", "192.0.2.1", nil, "192.0.2.1"},
		{"ipv6 literal", "2001:db8::1", nil, "2001:db8::1"},
		{"first A record", "first.test", func() {
			systemLookup = func(context.Context, string, string) ([]net.IP, error) {
				return []net.IP{net.IPv4(203, 0, 113, 5), net.IPv4(203, 0, 113, 6)}, nil
			}
		}, "203.0.113.5"},
		{"resolve error passes through", "broken.test", func() {
			systemLookup = func(context.Context, string, string) ([]net.IP, error) {
				return nil, errors.New("nxdomain")
			}
		}, "broken.test"},
		{"no A record passes through", "empty.test", func() {
			systemLookup = func(context.Context, string, string) ([]net.IP, error) {
				return nil, nil
			}
		}, "empty.test"},
	} {
		t.Run(c.name, func(t *testing.T) {
			resetResolver(t)
			if c.step != nil {
				c.step()
			}
			if got := FirstIPv4(ctx, c.host); got != c.want {
				t.Fatalf("FirstIPv4(%q) = %q, want %q", c.host, got, c.want)
			}
		})
	}
}

func TestSystemModeSkipsDoH(t *testing.T) {
	resetResolver(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("DoH endpoint called in system mode")
	}))
	t.Cleanup(srv.Close)
	useServer(t, srv, ModeSystem)
	systemLookup = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.IPv4(192, 0, 2, 7)}, nil
	}

	rec, err := Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.IPv4) != 1 || rec.Source != "system" {
		t.Fatalf("record = %+v", rec)
	}
	if ech, _, err := ECH(context.Background(), "example.com"); err != nil || ech != nil {
		t.Fatalf("system ECH = %x/%v, want nil/nil", ech, err)
	}
}
