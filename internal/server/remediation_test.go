package server

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/flynn/noise"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/noiseconn"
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

// Review #5 / H2: eviction at the cap drops the oldest key and keeps a
// recently-touched honest client's bucket intact.
func TestUDPLimiterEvictionKeepsRecent(t *testing.T) {
	var l udpHSLimiter
	for i := 0; i < limiterMaxIPs; i++ {
		if !l.allow("192.0.2." + strconv.Itoa(i%256) + ":" + strconv.Itoa(i)) {
			t.Fatalf("insert %d unexpectedly refused", i)
		}
		// Distinct last-touched stamps so "oldest" is well-defined.
		time.Sleep(time.Millisecond / 4)
	}
	// Pin one honest key as most-recent.
	honest := "192.0.2.1:1"
	if !l.allow(honest) {
		t.Fatal("honest key refused")
	}
	if !l.allow("198.51.100.200:1") {
		t.Fatal("new key refused at cap")
	}
	if len(l.m) > limiterMaxIPs {
		t.Fatalf("limiter grew past cap: %d", len(l.m))
	}
	if _, ok := l.m[honest]; !ok {
		t.Fatal("recently-touched honest key was evicted — H2 regression")
	}
}

// Review #5 / H3: on a live UDP session a wrong-length garbage datagram is
// silently dropped (never re-answered); a valid re-sent IK msg1 from the
// same address is still re-answered (msg2-loss recovery).
func TestUDPLiveSessionGarbageGate(t *testing.T) {
	f, port := startUDP(t)
	p := f.enroll("laptop")

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	remote, err := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	static := &noise.DHKey{Private: priv.Bytes(), Public: priv.PublicKey().Bytes()}
	var serverPub [32]byte
	copy(serverPub[:], p.NoiseServerPub)

	msg1, dc, err := noiseconn.HandshakeDatagramClient(static, serverPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(msg1, remote); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65536)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("waiting for msg2: %v", err)
	}
	key, err := dc.Finish(buf[:n])
	if err != nil {
		t.Fatalf("Finish msg2: %v", err)
	}
	sess, err := noiseconn.NewUDPSession(key, func(b []byte) error {
		_, err := pc.WriteTo(b, remote)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// First-frame HMAC — without it serveUDPSession times out and removes
	// the table entry, so the live-session path would never be hit.
	if err := protocol.WriteFrame(sess, protocol.TypeResponse, auth.Response(f.verifier, dc.HandshakeHash())); err != nil {
		t.Fatalf("handshake response: %v", err)
	}
	// Drain incoming datagrams into the session (acks stop the retransmit
	// ticker from polluting the socket) and report every arrival so the
	// assertions below can watch for re-answers.
	received := make(chan int, 16)
	go func() {
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				close(received)
				return
			}
			if addr.String() != remote.String() {
				continue
			}
			_ = sess.HandleDatagram(buf[:n])
			select {
			case received <- n:
			default:
			}
		}
	}()
	// Wait for the client's ack of the Response frame to round-trip (the
	// server's first-frame HMAC verify + ack), then a beat more for
	// serveUDPSession to enter ServeConn.
	time.Sleep(500 * time.Millisecond)
	for len(received) > 0 { // settle: drop anything still queued
		<-received
	}

	// Wrong-length garbage from the live session's address: no reply.
	if _, err := pc.WriteTo(make([]byte, 50), remote); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-received:
		t.Fatalf("wrong-length garbage was re-answered (%d bytes) — H3 regression", n)
	case <-time.After(400 * time.Millisecond):
		// silence — correct
	}

	// A fresh valid msg1 from the same address: re-answered with msg2.
	freshMsg1, _, err := noiseconn.HandshakeDatagramClient(static, serverPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(freshMsg1, remote); err != nil {
		t.Fatal(err)
	}
	select {
	case <-received:
		// msg2 re-answer arrived
	case <-time.After(2 * time.Second):
		t.Fatal("valid re-sent msg1 was not re-answered — msg2-loss recovery broken")
	}
}
