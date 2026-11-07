package client

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"vpscontroller/internal/vault"
)

func TestWSNAttempts(t *testing.T) {
	tests := []struct {
		name      string
		port      int
		proxied   bool
		direct    bool
		cleartext bool
		want      []wsnAttempt
	}{
		{"proxied app port", 8443, true, true, false,
			[]wsnAttempt{{"wss", 443}}},
		{"proxied app port cleartext", 8443, true, true, true,
			[]wsnAttempt{{"wss", 443}, {"ws", 80}, {"ws", 8443}}},
		{"proxied 443 cleartext", 443, true, true, true,
			[]wsnAttempt{{"wss", 443}, {"ws", 80}}},
		{"proxied 80 cleartext", 80, true, true, true,
			[]wsnAttempt{{"wss", 443}, {"ws", 80}}},
		{"direct domain app port", 8443, false, true, false,
			[]wsnAttempt{{"wss", 443}, {"wss", 8443}}},
		{"direct domain app port cleartext", 8443, false, true, true,
			[]wsnAttempt{{"wss", 443}, {"wss", 8443}, {"ws", 80}, {"ws", 8443}}},
		{"direct domain 443", 443, false, true, false,
			[]wsnAttempt{{"wss", 443}}},
		{"direct domain 443 cleartext", 443, false, true, true,
			[]wsnAttempt{{"wss", 443}, {"ws", 80}}},
		{"direct domain 80 cleartext", 80, false, true, true,
			[]wsnAttempt{{"wss", 443}, {"wss", 80}, {"ws", 80}}},
		{"ip app port", 8443, false, false, false,
			[]wsnAttempt{{"wss", 8443}}},
		{"ip app port cleartext", 8443, false, false, true,
			[]wsnAttempt{{"wss", 8443}, {"ws", 8443}}},
		{"ip 443", 443, false, false, false,
			[]wsnAttempt{{"wss", 443}}},
		{"ip 443 cleartext", 443, false, false, true,
			[]wsnAttempt{{"wss", 443}}},
	}
	for _, tt := range tests {
		got := wsnAttempts(tt.port, tt.proxied, tt.direct, tt.cleartext)
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: wsnAttempts = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestWSNAttemptsNoDuplicates(t *testing.T) {
	seen := map[wsnAttempt]bool{}
	for _, a := range wsnAttempts(80, false, true, true) {
		if seen[a] {
			t.Fatalf("duplicate carriage %v", a)
		}
		seen[a] = true
	}
}

func TestCleartextHint(t *testing.T) {
	base := errors.New("all carriages failed")
	if got := addCleartextHint(base); !strings.Contains(got.Error(), cleartextDisabledHint) {
		t.Fatalf("hint missing: %v", got)
	}
	if !errors.Is(addCleartextHint(base), base) {
		t.Fatal("hint wrapper lost the underlying cause")
	}
	if addCleartextHint(nil) != nil {
		t.Fatal("nil error must stay nil")
	}

	// profileCleartextPossible drives whether the hint is shown.
	proxied := vault.Profile{Host: "edge.example.com", IP: "203.0.113.7", ReverseProxy: true, Port: 8443}
	if !profileCleartextPossible(proxied, proxied.Port) {
		t.Fatal("proxied domain should report a possible cleartext carriage")
	}
	ip443 := vault.Profile{Host: "203.0.113.7", IP: "203.0.113.7", Port: 443}
	if profileCleartextPossible(ip443, ip443.Port) {
		t.Fatal("IP leg on 443 has no cleartext carriage")
	}
}

func TestFailoverOrderIncludesWSN(t *testing.T) {
	want := []string{"tcp", "ws", "grpc", "wsn", "http"}
	got := failoverOrder("")
	if len(got) != len(want) {
		t.Fatalf("failoverOrder = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("failoverOrder[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	// Shell drops only http — wsn must flow through.
	shell := dialPairs(vault.Profile{Host: "h.example.com"}, "", "", notHTTP)
	var protos []string
	for _, pr := range shell {
		if pr.Proto == "http" {
			t.Fatalf("notHTTP leaked http: %v", shell)
		}
		protos = append(protos, pr.Proto)
	}
	// One address group × 4 stream protos (http filtered).
	if len(protos) != 4 {
		t.Fatalf("shell protos = %v, want 4 entries", protos)
	}
	hasWSN := false
	for _, pr := range protos {
		if pr == "wsn" {
			hasWSN = true
		}
	}
	if !hasWSN {
		t.Fatalf("shell protos missing wsn: %v", protos)
	}
}
