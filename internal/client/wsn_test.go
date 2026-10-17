package client

import (
	"testing"

	"vpscontroller/internal/vault"
)

func TestCleartextPorts(t *testing.T) {
	// Domain, advertised 443 → 80 first (the HTTP front owns it —
	// redirect or direct upgrade), then the app port as fallback.
	// ponytail: a silent 80 costs one OS TCP timeout before the app port.
	if got := cleartextPorts(443, true); len(got) != 2 || got[0] != 80 || got[1] != 443 {
		t.Fatalf("cleartextPorts(443, true) = %v, want [80 443]", got)
	}
	// Domain already on 80 → no duplicate.
	if got := cleartextPorts(80, true); len(got) != 1 || got[0] != 80 {
		t.Fatalf("cleartextPorts(80, true) = %v, want [80]", got)
	}
	// IP address: never port 80 — no Host header games to an IP.
	if got := cleartextPorts(443, false); len(got) != 1 || got[0] != 443 {
		t.Fatalf("cleartextPorts(443, false) = %v, want [443]", got)
	}
}

func TestFailoverOrderIncludesWSN(t *testing.T) {
	want := []string{"tcp", "ws", "grpc", "wsn", "http", "udp"}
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
	// One address group × 5 stream protos (http filtered).
	if len(protos) != 5 {
		t.Fatalf("shell protos = %v, want 5 entries", protos)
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
