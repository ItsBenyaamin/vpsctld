package tui

import (
	"testing"

	"vpscontroller/internal/vault"
)

// dialTarget must show the address the plan will actually dial. With a stored
// pin that is the pin — showing Host made the log say "dialing example.com…"
// while the client dialed the pinned (and, in the bug report, malformed)
// value.
func TestDialTargetShowsDialPin(t *testing.T) {
	p := vault.Profile{Host: "example.com", IP: "203.0.113.7", DialHostOverride: "203.0.113.9:8443"}
	if got := dialTarget(p, ""); got != "203.0.113.9:8443" {
		t.Fatalf("dialTarget() = %q, want the dial pin", got)
	}
	// A session-only pin wins over the stored one, same as the dial plan.
	p.ConnectDialHost = "198.51.100.1"
	if got := dialTarget(p, ""); got != "198.51.100.1" {
		t.Fatalf("dialTarget() = %q, want the session pin", got)
	}
	p.ConnectDialHost = ""
	p.DialHostOverride = ""
	if got := dialTarget(p, "domain"); got != "example.com" {
		t.Fatalf("dialTarget() = %q, want the domain when no pin is set", got)
	}
}
