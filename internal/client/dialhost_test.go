package client

import (
	"context"
	"io"
	"strings"
	"testing"

	"vpscontroller/internal/vault"
)

// A pasted URL must never become a dial target. The client used to split
// "https://example.net" with SplitHostPort, dial host "https" on port 443, and
// bracket the whole URL for ws/grpc — every attempt then failed DNS with a
// message that named neither the profile nor the fix.
func TestValidateDialHostRejectsURL(t *testing.T) {
	for _, raw := range []string{
		"https://example.net",
		"http://example.net",
		"HTTPS://example.net/portal",
		"https://user:pass@example.net:8443/x?y=1",
	} {
		err := ValidateDialHost(raw)
		if err == nil {
			t.Fatalf("ValidateDialHost(%q) = nil, want an error", raw)
		}
		if !strings.Contains(err.Error(), "is a URL") {
			t.Fatalf("ValidateDialHost(%q) = %q, want a URL-specific message", raw, err)
		}
		if !strings.Contains(err.Error(), "example.net") {
			t.Fatalf("ValidateDialHost(%q) = %q, want the host it would have dialed", raw, err)
		}
	}
	if err := ValidateDialHost("https://"); err == nil || !strings.Contains(err.Error(), "is a URL") {
		t.Fatalf("ValidateDialHost(%q) = %v, want a URL error", "https://", err)
	}
}

func TestValidateDialHost(t *testing.T) {
	valid := []string{
		"",
		"203.0.113.7",
		"vps.internal",
		"vps.internal:8443",
		"203.0.113.7:8443",
		"[::1]:8443",
		"2001:db8::1",
	}
	for _, d := range valid {
		if err := ValidateDialHost(d); err != nil {
			t.Fatalf("ValidateDialHost(%q) = %v, want nil", d, err)
		}
	}
	invalid := map[string]string{
		"vps.internal:notaport": "invalid port",
		"vps.internal:70000":    "invalid port",
		":443":                  "missing a host",
		"a b":                   "not an address",
		"/path":                 "not an address",
		"user@host":             "not an address",
		"host/path":             "not an address",
	}
	for d, want := range invalid {
		err := ValidateDialHost(d)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("ValidateDialHost(%q) = %v, want %q", d, err, want)
		}
	}
}

func TestNormalizeDialHost(t *testing.T) {
	cases := map[string]string{
		"":                                     "",
		"  example.net  ":                        "example.net",
		"https://example.net":                    "example.net",
		"http://example.net/":                    "example.net",
		"https://example.net:8443/path?q=1#frag": "example.net:8443",
		"https://user:pass@example.net/portal":   "example.net",
		"https://[2001:db8::1]:8443/x":         "[2001:db8::1]:8443",
		"203.0.113.7:8443":                     "203.0.113.7:8443",
		"2001:db8::1":                          "2001:db8::1",
	}
	for raw, want := range cases {
		got, err := NormalizeDialHost(raw)
		if err != nil {
			t.Fatalf("NormalizeDialHost(%q) = %v", raw, err)
		}
		if got != want {
			t.Fatalf("NormalizeDialHost(%q) = %q, want %q", raw, got, want)
		}
	}
	if _, err := NormalizeDialHost("https://"); err == nil {
		t.Fatal("NormalizeDialHost(\"https://\") = nil error, want \"has no address\"")
	}
}

func TestPinHostPort(t *testing.T) {
	cases := []struct {
		pin  string
		host string
		port int
	}{
		{"203.0.113.7", "203.0.113.7", 443},
		{"vps.internal:8443", "vps.internal", 8443},
		{"[::1]:8443", "::1", 8443},
		{"[::1]", "::1", 443},
		{"2001:db8::1", "2001:db8::1", 443},
	}
	for _, c := range cases {
		host, err := pinHost(c.pin)
		if err != nil {
			t.Fatalf("pinHost(%q): %v", c.pin, err)
		}
		if host != c.host {
			t.Fatalf("pinHost(%q) = %q, want %q", c.pin, host, c.host)
		}
		port, err := pinPort(c.pin)
		if err != nil {
			t.Fatalf("pinPort(%q): %v", c.pin, err)
		}
		if port != c.port {
			t.Fatalf("pinPort(%q) = %d, want %d", c.pin, port, c.port)
		}
	}
	// The exact production failure: SplitHostPort saw host "https" and
	// port "//example.net", then fell back to 443.
	if _, err := pinHost("https://example.net"); err == nil {
		t.Fatal("pinHost accepted a URL")
	}
	if _, err := pinPort("https://example.net"); err == nil {
		t.Fatal("pinPort fell back to a port for a URL")
	}
}

func TestDialTargetsMalformedPinYieldsNoTarget(t *testing.T) {
	p := vault.Profile{Host: "example.com", IP: "203.0.113.7", DialHostOverride: "https://example.net"}
	if got := dialTargets(p, ""); len(got) != 0 {
		t.Fatalf("dialTargets() = %v, want no target for a malformed pin", got)
	}
	if got := dialPort(p, "example.net"); got != p.Port {
		t.Fatalf("dialPort() = %d, want the profile port %d (never a guessed 443)", got, p.Port)
	}
}

func TestValidateProfileDial(t *testing.T) {
	p := vault.Profile{Name: "laptop", Host: "example.com", DialHostOverride: "https://example.net"}
	err := ValidateProfileDial(p)
	if err == nil {
		t.Fatal("ValidateProfileDial accepted a URL pin")
	}
	for _, want := range []string{"laptop", "is a URL", "--clear-dial-host", "vpsctl set"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ValidateProfileDial() = %q, want %q", err, want)
		}
	}
	// A valid pin, or no pin at all, passes.
	if err := ValidateProfileDial(vault.Profile{DialHostOverride: "203.0.113.7:8443"}); err != nil {
		t.Fatalf("ValidateProfileDial(valid) = %v", err)
	}
	if err := ValidateProfileDial(vault.Profile{Host: "example.com"}); err != nil {
		t.Fatalf("ValidateProfileDial(no pin) = %v", err)
	}
}

// Every dial entry point must refuse the bad pin before it builds a target
// list or opens a socket.
func TestDialEntryPointsRejectMalformedPin(t *testing.T) {
	p := vault.Profile{
		ID: "laptop", Name: "laptop",
		Host: "example.com", IP: "203.0.113.7", Port: 8443,
		ReverseProxy:     true,
		DialHostOverride: "https://example.net",
	}
	ctx := context.Background()

	if _, err := dialAddrs(ctx, p, "", func(context.Context, string) (io.ReadWriteCloser, error) {
		t.Fatal("dialAddrs dialed a malformed pin")
		return nil, nil
	}); err == nil {
		t.Fatal("dialAddrs accepted a URL pin")
	}

	if _, err := DialWS(ctx, p); err == nil || !strings.Contains(err.Error(), "is a URL") {
		t.Fatalf("DialWS() = %v, want the URL error", err)
	}
	if _, err := DialGRPC(ctx, p); err == nil || !strings.Contains(err.Error(), "is a URL") {
		t.Fatalf("DialGRPC() = %v, want the URL error", err)
	}
	if _, _, err := runHTTPOp(ctx, p, nil, "op", "true", io.Discard); err == nil || !strings.Contains(err.Error(), "is a URL") {
		t.Fatalf("runHTTPOp() = %v, want the URL error", err)
	}
	if _, err := postOneShot(ctx, p, nil); err == nil || !strings.Contains(err.Error(), "is a URL") {
		t.Fatalf("postOneShot() = %v, want the URL error", err)
	}
	if _, err := withFailover(ctx, p, nil, nil, func(context.Context, vault.Profile, string) error {
		t.Fatal("withFailover dialed a malformed pin")
		return nil
	}); err == nil || !strings.Contains(err.Error(), "is a URL") {
		t.Fatalf("withFailover() = %v, want the URL error", err)
	}
}
