package client

import (
	"reflect"
	"testing"

	"vpscontroller/internal/vault"
)

func TestWSNAttempts(t *testing.T) {
	// Domain: the HTTP front owns 80, then TLS on 443 (a front that
	// terminates TLS), then the app port directly. A bare IP has no front.
	tests := []struct {
		name   string
		port   int
		domain bool
		want   []wsnAttempt
	}{
		{"proxied 443", 443, true, []wsnAttempt{{"ws", 80}, {"wss", 443}}},
		{"proxied 80", 80, true, []wsnAttempt{{"wss", 443}, {"ws", 80}}},
		{"proxied app port", 8080, true, []wsnAttempt{{"ws", 80}, {"wss", 443}, {"ws", 8080}}},
		{"ip", 443, false, []wsnAttempt{{"ws", 443}}},
	}
	for _, tt := range tests {
		if got := wsnAttempts(tt.port, tt.domain); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: wsnAttempts = %v, want %v", tt.name, got, tt.want)
		}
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
