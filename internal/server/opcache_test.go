package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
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

// H2/H3 recording: with an entry bound, fw.json/write frames (Error,
// transfer Offer/chunk, the renew cert Stdout) are recorded exactly
// once; Pong and the FileAck resume handshake are not op results and
// stay out; raw frames keep their explicit single recording (run/shell
// sinks, writeExit) with no double-count from the writer.
func TestFrameWriterRecordsResultFramesOnce(t *testing.T) {
	c := newOpCache()
	e, _ := c.lookupOrReserve("fw-op")
	var buf bytes.Buffer
	fw := newFrameWriter(&buf)
	fw.entry = e
	if err := fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "nope"}); err != nil {
		t.Fatal(err)
	}
	if err := fw.json(protocol.TypeFileOffer, protocol.Offer{Name: "f", Size: 3}); err != nil {
		t.Fatal(err)
	}
	if err := fw.write(protocol.TypeFileChunk, protocol.EncodeChunk(0, []byte("abc"))); err != nil {
		t.Fatal(err)
	}
	if err := fw.write(protocol.TypePong, nil); err != nil {
		t.Fatal(err)
	}
	if err := fw.json(protocol.TypeFileAck, protocol.FileAck{Offset: 0}); err != nil {
		t.Fatal(err)
	}
	if err := writeExit(fw, e, 1); err != nil {
		t.Fatal(err)
	}
	// run/shell sink shape: raw + explicit record, exactly once.
	b, err := protocol.EncodeFrame(protocol.TypeStdout, []byte("out"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fw.raw(b); err != nil {
		t.Fatal(err)
	}
	e.record(b)
	e.finish()

	var replay bytes.Buffer
	if err := e.replayTo(&replay); err != nil {
		t.Fatal(err)
	}
	var got []protocol.Type
	r := bytes.NewReader(replay.Bytes())
	for {
		typ, _, err := protocol.ReadFrame(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatal(err)
		}
		got = append(got, typ)
	}
	want := []protocol.Type{
		protocol.TypeError, protocol.TypeFileOffer, protocol.TypeFileChunk,
		protocol.TypeExit, protocol.TypeStdout,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("replay frames = %v, want %v", got, want)
	}
}

// N8: fw.write holds f.mu across wire-write + record, so under
// concurrency the op-cache replay order must match the wire order
// exactly. (Recording after raw released f.mu let a second writer's
// frame land between the first frame's write and its record.)
func TestFrameWriterWriteRecordOrderConcurrent(t *testing.T) {
	c := newOpCache()
	e, _ := c.lookupOrReserve("fw-order")
	var buf bytes.Buffer // writes are serialized by fw.mu
	fw := newFrameWriter(&buf)
	fw.entry = e

	const writers, per = 8, 25
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				payload := []byte(fmt.Sprintf("w%d-%03d", w, i))
				if err := fw.write(protocol.TypeStdout, payload); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	e.finish()

	frames := func(r io.Reader) []string {
		var out []string
		for {
			_, payload, err := protocol.ReadFrame(r)
			if err != nil {
				if errors.Is(err, io.EOF) {
					return out
				}
				t.Fatal(err)
			}
			out = append(out, string(payload))
		}
	}
	wire := frames(bytes.NewReader(buf.Bytes()))
	var replay bytes.Buffer
	if err := e.replayTo(&replay); err != nil {
		t.Fatal(err)
	}
	got := frames(bytes.NewReader(replay.Bytes()))
	if fmt.Sprint(got) != fmt.Sprint(wire) {
		t.Fatalf("replay order diverged from wire order:\nwire=%v\nreplay=%v", wire, got)
	}
	if len(got) != writers*per {
		t.Fatalf("replayed %d frames, want %d", len(got), writers*per)
	}
}

type failConn struct{}

func (failConn) Read([]byte) (int, error)  { return 0, io.EOF }
func (failConn) Write([]byte) (int, error) { return 0, errors.New("boom") }
func (failConn) Close() error              { return nil }

// H1: when the Ack write fails, the reserved entry must still finish —
// a duplicate waiting on it would otherwise hang forever (the finish
// used to be registered only after the Ack/hardened-Enable returns).
func TestServeAfterHelloAckFailureFinishesEntry(t *testing.T) {
	c, dev := testCore(t)
	op := hexOpID(t)
	rw := failConn{}
	err := c.serveAfterHello(connCtx{
		ctx: context.Background(),
		fw:  newFrameWriter(rw),
		rw:  rw,
		h: protocol.Hello{
			Session: "run", OpID: op, Cmd: "echo x", Ts: time.Now().Unix(),
		},
	}, ConnMeta{PeerSerial: dev.Serial, PeerPub: dev.TlsPub, ClientIP: "127.0.0.1"}, nil)
	if err == nil {
		t.Fatal("Ack write to a failing conn must fail serveAfterHello")
	}
	e, isNew := c.ops.lookupOrReserve(op)
	if isNew {
		t.Fatal("op entry lost after Ack failure")
	}
	if !e.isDone() {
		t.Fatal("entry never finished after Ack failure — duplicates would hang")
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
