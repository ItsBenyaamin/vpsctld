package server

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"vpscontroller/internal/protocol"
)

func stdoutFrame(t *testing.T, s string) []byte {
	t.Helper()
	b, err := protocol.EncodeFrame(protocol.TypeStdout, []byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// First sight reserves (owner executes); duplicates never re-execute and
// replay the recorded frames after finish (spec §5.9 layer 2).
func TestOpCacheFirstSightAndDuplicate(t *testing.T) {
	c := newOpCache()
	e1, isNew := c.lookupOrReserve("op-1")
	if !isNew {
		t.Fatal("first sight not marked new")
	}
	e2, isNew2 := c.lookupOrReserve("op-1")
	if isNew2 || e2 != e1 {
		t.Fatal("duplicate treated as new — would re-execute")
	}
	e1.record(stdoutFrame(t, "one"))
	e1.finish()

	var buf bytes.Buffer
	if err := e2.replayTo(&buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("one")) {
		t.Fatalf("replay = %q", buf.Bytes())
	}
}

// A duplicate arriving while the operation is in flight waits on finish.
func TestOpCacheWaiterReleasedOnFinish(t *testing.T) {
	c := newOpCache()
	e, _ := c.lookupOrReserve("inflight")
	released := make(chan struct{})
	go func() {
		<-e.done
		close(released)
	}()
	select {
	case <-released:
		t.Fatal("waiter released before finish")
	case <-time.After(50 * time.Millisecond):
	}
	e.finish()
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("waiter never released")
	}
}

// Per-op cache cap (1 MiB): past it the entry is uncacheable and holds no
// frames — duplicates get the executed-anyway error instead of a replay.
func TestOpCachePerOpByteCap(t *testing.T) {
	c := newOpCache()
	e, _ := c.lookupOrReserve("big")
	e.record(bytes.Repeat([]byte("x"), 600<<10))
	if e.isUncacheable() {
		t.Fatal("marked uncacheable below the 1 MiB cap")
	}
	e.record(bytes.Repeat([]byte("x"), 600<<10))
	if !e.isUncacheable() {
		t.Fatal("not marked uncacheable past the 1 MiB cap")
	}
	var buf bytes.Buffer
	if err := e.replayTo(&buf); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("uncacheable entry retained %d bytes", buf.Len())
	}
}

// Count eviction: the cache never exceeds 1024 entries; the oldest finished
// entry goes first, and an evicted op_id executes as new.
func TestOpCacheCountEviction(t *testing.T) {
	c := newOpCache()
	for i := 0; i < opMaxEntries; i++ {
		id := fmt.Sprintf("op-%04d", i)
		e, isNew := c.lookupOrReserve(id)
		if !isNew {
			t.Fatalf("%s treated as duplicate", id)
		}
		e.finish()
	}
	_, isNew := c.lookupOrReserve("overflow")
	if !isNew {
		t.Fatal("overflow treated as duplicate")
	}
	if _, ok := c.m["op-0000"]; ok {
		t.Fatal("oldest entry not evicted at the count cap")
	}
	if len(c.m) > opMaxEntries {
		t.Fatalf("%d entries > cap %d", len(c.m), opMaxEntries)
	}
}

// Age eviction: a finished op past the 10-minute TTL executes as new.
func TestOpCacheTTLExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := newOpCacheWithClock(opGlobalCap, func() time.Time { return now })
	e, isNew := c.lookupOrReserve("ttl-op")
	if !isNew {
		t.Fatal("first sight not new")
	}
	e.finish()
	now = now.Add(opTTL + time.Second)
	e2, isNew2 := c.lookupOrReserve("ttl-op")
	if !isNew2 {
		t.Fatal("expired op treated as duplicate")
	}
	if e2 == e {
		t.Fatal("expired entry reused")
	}
}

// Global byte budget (32 MiB in production; scaled down here): exceeding it
// evicts oldest finished entries.
func TestOpCacheGlobalByteBudget(t *testing.T) {
	c := newOpCacheWithClock(1<<20, time.Now) // 1 MiB budget
	for i := 0; i < 4; i++ {
		e, _ := c.lookupOrReserve(fmt.Sprintf("b%d", i))
		e.record(bytes.Repeat([]byte("y"), 400<<10))
		e.finish()
	}
	if _, ok := c.m["b0"]; ok {
		t.Fatal("b0 still cached past the global budget")
	}
	if c.globalUsed > 1<<20 {
		t.Fatalf("global budget %d exceeds cap", c.globalUsed)
	}
}

// Byte-identical request bytes presented again for the same op are rejected
// even with a fresh ts (spec §5.9 layer 2); different bytes pass through to
// the normal duplicate handling.
func TestOpCacheMsg1ReplayRejected(t *testing.T) {
	c := newOpCache()
	e, _ := c.lookupOrReserve("http-op")
	h1 := sha256.Sum256([]byte("request-bytes"))
	h2 := sha256.Sum256([]byte("different-bytes"))
	if !e.setMsg1(h1) {
		t.Fatal("first presentation rejected")
	}
	if e.setMsg1(h1) {
		t.Fatal("byte-identical replay accepted")
	}
	if !e.setMsg1(h2) {
		t.Fatal("different bytes rejected")
	}
}

// A duplicate replays while a late writer (a pump still flushing as its
// connection dies) records into the same entry: the slice must be read under
// the entry lock, and once finish has closed the recorded set is sealed —
// nothing recorded afterwards is ever replayed.
func TestOpCacheReplayRacesLateRecord(t *testing.T) {
	c := newOpCache()
	e, _ := c.lookupOrReserve("late-writer")
	frame := stdoutFrame(t, "sealed")
	e.finish()

	late := make(chan struct{})
	go func() {
		defer close(late)
		for i := 0; i < 500; i++ {
			e.record(frame)
		}
	}()
	var buf bytes.Buffer
	for i := 0; i < 500; i++ {
		if err := e.replayTo(&buf); err != nil {
			t.Fatal(err)
		}
	}
	<-late
	if buf.Len() != 0 {
		t.Fatalf("%d bytes replayed from frames recorded after finish", buf.Len())
	}
}
