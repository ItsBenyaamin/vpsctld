package server

import (
	"io"
	"sync"
	"time"
)

// op-cache bounds (spec §5.9 layer 2): 1024 entries, 10-min TTL, 32 MiB
// global byte budget, 1 MiB per op — over any of them the entry stops being
// replayable (never stops having executed).
const (
	opMaxEntries = 1024
	opTTL        = 10 * time.Minute
	opEntryCap   = 1 << 20
	opGlobalCap  = 32 << 20
)

// opCache tracks every operation id seen on this daemon. It is bounded,
// in-memory, and lost on restart (spec §5.10).
type opCache struct {
	mu         sync.Mutex
	m          map[string]*opEntry
	order      []string // insertion order for oldest-first eviction
	globalUsed int
	globalCap  int
	now        func() time.Time
}

// opEntry is one operation: done closes when execution finishes; frames are
// the recorded response frames for replay.
type opEntry struct {
	done    chan struct{}
	once    sync.Once
	c       *opCache
	expires time.Time

	mu          sync.Mutex
	frames      [][]byte
	size        int
	uncacheable bool
	msg1        [32]byte
	hasMsg1     bool
}

func newOpCache() *opCache {
	return newOpCacheWithClock(opGlobalCap, time.Now)
}

func newOpCacheWithClock(globalCap int, now func() time.Time) *opCache {
	return &opCache{
		m:         make(map[string]*opEntry),
		globalCap: globalCap,
		now:       now,
	}
}

// lookupOrReserve returns the entry for opID, creating it when this is the
// first presentation. isNew == true means the caller owns execution;
// otherwise the caller must wait on entry.done and replay the frames.
func (c *opCache) lookupOrReserve(opID string) (*opEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeLocked()
	if e, ok := c.m[opID]; ok {
		return e, false
	}
	e := &opEntry{
		done:    make(chan struct{}),
		c:       c,
		expires: c.now().Add(opTTL),
	}
	c.m[opID] = e
	c.order = append(c.order, opID)
	c.evictCountLocked()
	return e, true
}

// purgeLocked drops finished entries past their TTL (spec §5.9: unknown
// op_id after expiry executes as new).
func (c *opCache) purgeLocked() {
	now := c.now()
	for id, e := range c.m {
		if now.After(e.expires) && e.isDone() {
			c.removeLocked(id)
		}
	}
}

func (c *opCache) evictCountLocked() {
	for len(c.m) > opMaxEntries {
		if !c.evictOldestDoneLocked() {
			return // everything in-flight: a temporary over-cap is fine
		}
	}
}

func (c *opCache) evictOldestDoneLocked() bool {
	for _, id := range c.order {
		if e, ok := c.m[id]; ok && e.isDone() {
			c.removeLocked(id)
			return true
		}
	}
	return false
}

func (c *opCache) removeLocked(id string) {
	e, ok := c.m[id]
	if !ok {
		return
	}
	delete(c.m, id)
	c.globalUsed -= e.sizeOf()
	if c.globalUsed < 0 {
		c.globalUsed = 0
	}
	for i, x := range c.order {
		if x == id {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
}

// addBudget counts newly recorded bytes and evicts oldest finished entries
// while the global cap is exceeded (spec §5.9). Lock order: e.mu is never
// held while acquiring c.mu (see record), so c.mu → e.mu here is safe.
func (c *opCache) addBudget(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.globalUsed += n
	for c.globalUsed > c.globalCap {
		if !c.evictOldestDoneLocked() {
			return // only in-flight entries remain
		}
	}
}

func (c *opCache) subBudget(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.globalUsed -= n
	if c.globalUsed < 0 {
		c.globalUsed = 0
	}
}

// record stores one response frame for replay. Past the 1 MiB per-op cap the
// entry becomes uncacheable and drops what it held — the operation still
// ran; only the replay is lost.
func (e *opEntry) record(f []byte) {
	e.mu.Lock()
	if e.uncacheable {
		e.mu.Unlock()
		return
	}
	if e.isDone() {
		// Execution is over and replayTo is already reading: the recorded set
		// is sealed at finish, so a late writer (a pump still flushing as the
		// connection dies) must not append behind the reader's back.
		e.mu.Unlock()
		return
	}
	if e.size+len(f) > opEntryCap {
		dropped := e.size
		e.uncacheable = true
		e.frames = nil
		e.size = 0
		e.mu.Unlock()
		e.c.subBudget(dropped)
		return
	}
	e.frames = append(e.frames, f)
	e.size += len(f)
	e.mu.Unlock()
	e.c.addBudget(len(f))
}

// finish marks execution complete and wakes every waiting duplicate.
// Idempotent; always called by the owner (deferred in ServeConn).
func (e *opEntry) finish() {
	e.once.Do(func() { close(e.done) })
}

func (e *opEntry) isDone() bool {
	select {
	case <-e.done:
		return true
	default:
		return false
	}
}

func (e *opEntry) isUncacheable() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.uncacheable
}

func (e *opEntry) sizeOf() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.size
}

// replayTo writes the recorded response frames. It copies the slice header
// under e.mu: record can still run for a moment after finish closes, and
// reading e.frames unlocked is a data race with that append (flagged by
// -race). The copied range is stable — a later append writes past its len.
func (e *opEntry) replayTo(w io.Writer) error {
	e.mu.Lock()
	frames := e.frames
	e.mu.Unlock()
	for _, f := range frames {
		if _, err := w.Write(f); err != nil {
			return err
		}
	}
	return nil
}

// setMsg1 stores the SHA-256 of the first presenting request bytes for this
// op and reports whether this presentation is acceptable: byte-identical
// bytes are rejected outright even with a fresh ts, different bytes fall
// through to the normal duplicate handling (spec §5.9 layer 2).
func (e *opEntry) setMsg1(h [32]byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.hasMsg1 {
		e.msg1 = h
		e.hasMsg1 = true
		return true
	}
	return e.msg1 != h
}
