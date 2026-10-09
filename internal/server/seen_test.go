package server

import (
	"testing"
	"time"
)

func TestSeenCacheTTLAndLRU(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	s := newSeenCache(2, time.Minute)
	s.now = func() time.Time { return now }

	var k1, k2, k3 [32]byte
	k1[0], k2[0], k3[0] = 1, 2, 3

	if s.hit(k1) {
		t.Fatal("first sight must miss")
	}
	if !s.hit(k1) {
		t.Fatal("repeat within TTL must hit")
	}

	// TTL expiry: an old key counts as unseen again.
	now = now.Add(2 * time.Minute)
	if s.hit(k1) {
		t.Fatal("expired entry must miss")
	}

	// LRU: capacity 2, touch k1 → inserting k3 evicts k2 (coldest).
	now = now.Add(time.Hour) // reset clock past all TTLs for pure LRU check
	s = newSeenCache(2, time.Hour)
	s.now = func() time.Time { return now }
	s.hit(k1)
	s.hit(k2)
	s.hit(k1) // touch: k1 → front, k2 → back
	s.hit(k3) // evicts k2
	if !s.hit(k1) {
		t.Fatal("recently touched entry must survive eviction")
	}
	if !s.hit(k3) {
		t.Fatal("newest entry must be present")
	}
	// k2 probed last: a miss re-inserts it and evicts someone else.
	if s.hit(k2) {
		t.Fatal("coldest entry must be evicted")
	}
}
