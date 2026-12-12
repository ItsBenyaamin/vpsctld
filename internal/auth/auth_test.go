package auth

import (
	"bytes"
	"testing"
	"time"

	"vpscontroller/internal/protocol"
)

func TestKDFDeterministicAndDistinct(t *testing.T) {
	salt := []byte("0123456789abcdef0123456789abcdef")
	a, b := KDF("pass-one", salt), KDF("pass-one", salt)
	if !bytes.Equal(a, b) {
		t.Fatal("KDF not deterministic")
	}
	if bytes.Equal(a, KDF("pass-two", salt)) {
		t.Fatal("KDF collision across passwords")
	}
	if len(a) != 32 {
		t.Fatalf("len %d", len(a))
	}
}

func TestKDFIgnoresDashes(t *testing.T) {
	salt := []byte("0123456789abcdef0123456789abcdef")
	raw := "abcd2345abcd2345abcd2345"
	grouped := "abcd-2345-abcd-2345-abcd-2345"
	if !bytes.Equal(KDF(raw, salt), KDF(grouped, salt)) {
		t.Fatal("dashed display form must derive the same verifier")
	}
}

func TestChallengeVerify(t *testing.T) {
	key := KDF("secret", []byte("salt"))
	nonce := bytes.Repeat([]byte{7}, 32)
	resp := Response(key, nonce)
	if !Verify(key, nonce, resp) {
		t.Fatal("valid response rejected")
	}
	if Verify(key, nonce, make([]byte, 32)) {
		t.Fatal("bogus response accepted")
	}
	if Verify(key, nonce, resp[:16]) {
		t.Fatal("short response accepted")
	}
	other := KDF("secret2", []byte("salt"))
	if Verify(other, nonce, resp) {
		t.Fatal("wrong key accepted")
	}
}

func TestThrottle(t *testing.T) {
	th := NewThrottle(2, time.Minute)
	ip := "1.2.3.4"
	if !th.Allow(ip) {
		t.Fatal("fresh ip blocked")
	}
	th.Fail(ip)
	th.Fail(ip)
	if th.Allow(ip) {
		t.Fatal("ip not blocked after max fails")
	}
	if !th.Allow("5.6.7.8") {
		t.Fatal("other ip affected")
	}
	th.Succeed(ip)
	if !th.Allow(ip) {
		t.Fatal("not reset after success")
	}
}

func TestThrottleWindowExpiry(t *testing.T) {
	th := NewThrottle(1, 20*time.Millisecond)
	th.Fail("1.2.3.4")
	if th.Allow("1.2.3.4") {
		t.Fatal("should be blocked")
	}
	time.Sleep(40 * time.Millisecond)
	if !th.Allow("1.2.3.4") {
		t.Fatal("window did not expire")
	}
}

func TestEnrollProofBindsHelloMaterial(t *testing.T) {
	key := KDF("secret", []byte("salt"))
	nonce := bytes.Repeat([]byte{7}, 32)
	hello := protocol.Hello{
		Session:    "enroll",
		CSR:        []byte("csr"),
		NoisePub:   bytes.Repeat([]byte{9}, 32),
		DeviceName: "laptop",
	}
	hello.Proof = EnrollProof(key, nonce, &hello)
	if !VerifyEnrollProof(key, nonce, &hello) {
		t.Fatal("valid proof rejected")
	}
	for name, mutate := range map[string]func(*protocol.Hello){
		"csr":   func(h *protocol.Hello) { h.CSR = []byte("other") },
		"noise": func(h *protocol.Hello) { h.NoisePub = bytes.Repeat([]byte{8}, 32) },
		"name":  func(h *protocol.Hello) { h.DeviceName = "other" },
		"proof": func(h *protocol.Hello) { h.Proof = make([]byte, 32) },
		"nonce": func(h *protocol.Hello) {},
	} {
		got := hello
		mutate(&got)
		n := nonce
		if name == "nonce" {
			n = bytes.Repeat([]byte{6}, 32)
		}
		if VerifyEnrollProof(key, n, &got) {
			t.Fatalf("%s mutation accepted", name)
		}
	}
}

func TestThrottleMapIsBounded(t *testing.T) {
	th := NewThrottle(5, time.Minute)
	for i := 0; i < maxThrottleEntries*2; i++ {
		th.Fail(string(rune(i)))
	}
	if n := len(th.entries); n > maxThrottleEntries {
		t.Fatalf("throttle map grew to %d entries", n)
	}
}

func TestBudgetBackoffCapped(t *testing.T) {
	b := NewBudget(1, 25*time.Hour)
	for i := 0; i < 12; i++ {
		b.blockedTo = time.Time{}
		b.Fail()
		if d := time.Until(b.blockedTo); d > maxBudgetBackoff+time.Second {
			t.Fatalf("backoff = %v, want <= %v", d, maxBudgetBackoff)
		}
	}
}

// S3: failures recorded while already blocked must not extend the block
// (Budget) or count toward the key (Throttle).
func TestBudgetFailWhileBlockedDoesNotExtend(t *testing.T) {
	b := NewBudget(2, time.Minute)
	b.Fail()
	b.Fail() // reaches max → blocked, backoff = window
	if b.Allow() {
		t.Fatal("budget should be blocked")
	}
	blockedTo, backoff := b.blockedTo, b.backoff
	for i := 0; i < 10; i++ {
		b.Fail()
	}
	if !b.blockedTo.Equal(blockedTo) {
		t.Fatalf("blockedTo extended while blocked: %v → %v", blockedTo, b.blockedTo)
	}
	if b.backoff != backoff {
		t.Fatalf("backoff grew while blocked: %v → %v", backoff, b.backoff)
	}
	if len(b.fails) != 0 {
		t.Fatalf("blocked-state failures recorded: %d fails queued", len(b.fails))
	}
}

func TestThrottleFailWhileBlockedIsNoOp(t *testing.T) {
	th := NewThrottle(2, time.Minute)
	th.Fail("1.2.3.4")
	th.Fail("1.2.3.4")
	if th.Allow("1.2.3.4") {
		t.Fatal("key should be blocked after max fails")
	}
	th.Fail("1.2.3.4")
	th.Fail("1.2.3.4")
	if got := th.entries["1.2.3.4"].fails; got != 2 {
		t.Fatalf("blocked-state failures recorded: fails=%d, want 2", got)
	}
}

func TestGlobalBudget(t *testing.T) {
	b := NewBudget(3, time.Minute)
	b.Fail()
	b.Fail()
	if !b.Allow() {
		t.Fatal("under budget but blocked")
	}
	b.Fail() // reaches max → blocked with backoff
	if b.Allow() {
		t.Fatal("over budget but allowed")
	}
	b.Succeed()
	if !b.Allow() {
		t.Fatal("success did not clear backoff")
	}
}
