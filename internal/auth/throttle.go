package auth

import (
	"sync"
	"time"
)

type throttleEntry struct {
	fails int
	first time.Time
}

// Throttle counts auth failures per key (IP) within a sliding window.
// maxFails failures inside window blocks the key until the window expires.
const maxThrottleEntries = 4096

type Throttle struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string]*throttleEntry
}

// NewThrottle creates a per-key failure throttle.
func NewThrottle(maxFails int, window time.Duration) *Throttle {
	return &Throttle{max: maxFails, window: window, entries: map[string]*throttleEntry{}}
}

// Allow reports whether the key may attempt authentication.
func (t *Throttle) Allow(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[key]
	if !ok {
		return true
	}
	if time.Since(e.first) > t.window {
		delete(t.entries, key)
		return true
	}
	return e.fails < t.max
}

// Fail records a failed authentication attempt. Failures recorded while
// the key is already blocked are dropped (no-op): an attacker hammering a
// blocked key must not count, accumulate, or otherwise sustain the block
// beyond its window. The window is anchored at the first failure and is
// never extended here.
func (t *Throttle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[key]
	if !ok || time.Since(e.first) > t.window {
		t.makeRoom()
		t.entries[key] = &throttleEntry{fails: 1, first: time.Now()}
		return
	}
	if e.fails >= t.max {
		return // already blocked: do not record or extend
	}
	e.fails++
}

// makeRoom keeps an IP spray from growing the map without bound. Expired
// entries go first; if the map is still full, one live key is evicted (the
// global budget remains the backstop for that IP).
func (t *Throttle) makeRoom() {
	if len(t.entries) < maxThrottleEntries {
		return
	}
	now := time.Now()
	for k, e := range t.entries {
		if now.Sub(e.first) > t.window {
			delete(t.entries, k)
		}
	}
	if len(t.entries) >= maxThrottleEntries {
		for k := range t.entries {
			delete(t.entries, k)
			break
		}
	}
}

// Succeed clears the key's failure state after a success.
func (t *Throttle) Succeed(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, key)
}

// maxBudgetBackoff caps exponential backoff so a long attack cannot lock the
// daemon out for days once the client is fixed.
const maxBudgetBackoff = 24 * time.Hour

// Budget is a server-wide failure budget (spec §4 invariant 6): once max
// fails occur inside the window, everything is blocked; repeated overflow
// doubles the blocked duration (exponential backoff), capped at 24h.
type Budget struct {
	mu        sync.Mutex
	max       int
	window    time.Duration
	fails     []time.Time
	blockedTo time.Time
	backoff   time.Duration
}

// NewBudget creates a global failure budget.
func NewBudget(max int, window time.Duration) *Budget {
	return &Budget{max: max, window: window}
}

// Allow reports whether any authentication attempt may proceed.
func (b *Budget) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if time.Now().Before(b.blockedTo) {
		return false
	}
	b.prune()
	return true
}

// Fail records a failure against the global budget. While the budget is
// already blocked this is a no-op: recording further failures (and,
// worse, re-arming the exponential backoff on each batch) would let an
// attacker extend the lockout indefinitely simply by continuing to probe
// while blocked. The block ends at blockedTo regardless of blocked-state
// traffic; only a success (Succeed) or expiry clears it.
func (b *Budget) Fail() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if now.Before(b.blockedTo) {
		return // already blocked: do not record or extend
	}
	b.fails = append(b.fails, now)
	b.prune()
	if len(b.fails) >= b.max {
		if b.backoff == 0 {
			b.backoff = b.window
		} else {
			b.backoff *= 2
		}
		if b.backoff > maxBudgetBackoff {
			b.backoff = maxBudgetBackoff
		}
		b.blockedTo = now.Add(b.backoff)
		b.fails = nil
	}
}

// Succeed resets the global budget after a successful authentication: a
// legitimate success proves the block is harming the real operator, not an
// attacker (availability-first; attackers cannot succeed without credentials).
func (b *Budget) Succeed() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.backoff = 0
	b.blockedTo = time.Time{}
	b.fails = nil
}

func (b *Budget) prune() {
	cutoff := time.Now().Add(-b.window)
	i := 0
	for i < len(b.fails) && b.fails[i].Before(cutoff) {
		i++
	}
	if i > 0 {
		b.fails = append(b.fails[:0], b.fails[i:]...)
	}
}
