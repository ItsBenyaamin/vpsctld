package server

import (
	"errors"
	"testing"
	"time"
	"vpscontroller/internal/protocol"
)

// Review Critical #1: while the global budget is blocked, an unauthenticated
// peer is dropped before the challenge, and an allowlisted cert holder still
// gets one (and can clear the block via authSucceed).
func TestBudgetBlockedAdmission(t *testing.T) {
	c, dev := testCore(t)
	for i := 0; i < 30; i++ {
		c.budget.Fail()
	}
	if c.budget.Allow() {
		t.Fatal("budget should be blocked after 30 fails")
	}

	// Unauthenticated: dropped with errBudgetBlocked, no challenge frame.
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, ClientIP: "203.0.113.9"})
	select {
	case err := <-done:
		if !errors.Is(err, errBudgetBlocked) {
			t.Fatalf("unauthenticated err = %v, want errBudgetBlocked", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("unauthenticated ServeConn did not return")
	}
	_ = cli.Close()

	// Authorized: the challenge still arrives while blocked.
	cli2, _ := startConn(c, ConnMeta{
		NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub,
		ClientIP: "203.0.113.10",
	})
	defer cli2.Close()
	typ, _ := readFrameT(t, cli2)
	if typ != protocol.TypeChallenge {
		t.Fatalf("authorized peer got frame %#02x under block, want challenge", typ)
	}
}

// Review Critical #1: loopback keys never enter the per-IP throttle — 5
// failed challenges from nginx's address must not lock out every client.
func TestAuthFailLoopbackSkipsThrottle(t *testing.T) {
	c, _ := testCore(t)
	for i := 0; i < 10; i++ {
		c.authFail("127.0.0.1")
		c.authFail("::1")
	}
	if !c.throttle.Allow("127.0.0.1") || !c.throttle.Allow("::1") {
		t.Fatal("loopback key was throttled — every proxied client would be locked out")
	}
	// A real remote key still throttles after max (5) fails.
	for i := 0; i < 5; i++ {
		c.authFail("198.51.100.7")
	}
	if c.throttle.Allow("198.51.100.7") {
		t.Fatal("remote key not throttled after 5 fails")
	}
}

func TestAuthBudgetBlocksThenSucceedClears(t *testing.T) {
	c, _ := testCore(t)
	for i := 0; i < 30; i++ {
		c.authFail("198.51.100.50")
	}
	if c.budget.Allow() {
		t.Fatal("budget should be blocked")
	}
	c.authSucceed("198.51.100.50")
	if !c.budget.Allow() {
		t.Fatal("authSucceed did not clear the budget block")
	}
	if !c.throttle.Allow("198.51.100.50") {
		t.Fatal("authSucceed did not clear the per-IP throttle")
	}
}
