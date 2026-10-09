package server

import (
	"container/list"
	"sync"
	"time"
)

// seenCache is the handshake seen-cache (spec §5.9 layer 1, plan T13): LRU
// of recently presented handshake prefixes; a byte-for-byte replayed msg1 is
// rejected before any Noise work. Key = SHA-256 of the first 32 bytes of
// msg1, so an attacker cannot vary trailing bytes to dodge the check —
// everything IK-keyed is determined by the first 32 bytes (client ephemeral).
type seenCache struct {
	mu    sync.Mutex
	cap   int
	ttl   time.Duration
	now   func() time.Time
	order *list.List             // front = most recent
	items map[[32]byte]*list.Element
}

type seenEntry struct {
	key [32]byte
	at  time.Time
}

func newSeenCache(capacity int, ttl time.Duration) *seenCache {
	return &seenCache{
		cap:   capacity,
		ttl:   ttl,
		now:   time.Now,
		order: list.New(),
		items: make(map[[32]byte]*list.Element),
	}
}

// hit reports whether key was already seen (duplicate → reject). On a miss
// the key is recorded. TTL-expired entries count as unseen.
func (s *seenCache) hit(key [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.items[key]; ok {
		e := el.Value.(*seenEntry)
		if s.now().Sub(e.at) <= s.ttl {
			s.order.MoveToFront(el)
			return true
		}
		s.order.Remove(el)
		delete(s.items, key)
	}
	for s.order.Len() >= s.cap {
		back := s.order.Back()
		if back == nil {
			break
		}
		s.order.Remove(back)
		delete(s.items, back.Value.(*seenEntry).key)
	}
	s.items[key] = s.order.PushFront(&seenEntry{key: key, at: s.now()})
	return false
}
