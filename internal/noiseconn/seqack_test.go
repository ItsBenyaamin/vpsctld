package noiseconn

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"
)

// pipeOpts is the injectable network between two sessions (plan T14 step 1:
// drop/reorder/dup harness).
type pipeOpts struct {
	loss            float64
	dup             float64
	reorder         float64
	retransmitEvery time.Duration
	maxTries        int
	pingEvery       time.Duration
}

// newPipePair wires two sessions through lossy async pumps — async because
// HandleDatagram may ack re-entrantly (production sendTo is WriteTo to a
// socket, never a synchronous callback).
func newPipePair(o pipeOpts) (a, b *UDPSession, cleanup func()) {
	qa := make(chan []byte, 8192)
	qb := make(chan []byte, 8192)

	mk := func(send func([]byte) error) *UDPSession {
		s, err := NewUDPSession(bytes.Repeat([]byte{0x11}, 32), send)
		if err != nil {
			panic(err)
		}
		s.mu.Lock()
		if o.retransmitEvery > 0 {
			s.retransmitEvery = o.retransmitEvery
		}
		if o.maxTries > 0 {
			s.maxTries = o.maxTries
		}
		if o.pingEvery > 0 {
			s.pingEvery = o.pingEvery
		}
		s.mu.Unlock()
		return s
	}
	a = mk(func(d []byte) error { qa <- d; return nil })
	b = mk(func(d []byte) error { qb <- d; return nil })

	var wg sync.WaitGroup
	pump := func(ch chan []byte, s *UDPSession, seed int64) {
		defer wg.Done()
		rnd := rand.New(rand.NewSource(seed))
		var held [][]byte
		deliver := func(d []byte) { _ = s.HandleDatagram(d) }
		for d := range ch {
			if rnd.Float64() < o.loss {
				continue
			}
			dupIt := rnd.Float64() < o.dup
			reo := rnd.Float64() < o.reorder
			if reo {
				held = append(held, d)
				if len(held) < 3 {
					continue
				}
				rnd.Shuffle(len(held), func(i, j int) { held[i], held[j] = held[j], held[i] })
				for _, h := range held {
					deliver(h)
				}
				held = held[:0]
				continue
			}
			deliver(d)
			if dupIt {
				deliver(d)
			}
		}
	}
	wg.Add(2)
	go pump(qa, b, 1)
	go pump(qb, a, 2)
	return a, b, func() {
		a.Close()
		b.Close()
		<-a.done // tickers stopped: no more sends into the pumps
		<-b.done
		close(qa)
		close(qb)
		wg.Wait()
	}
}

// readN reads exactly n ordered plaintext bytes from s.
func readN(t *testing.T, s *UDPSession, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := readFull(s, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	return buf
}

func readFull(s *UDPSession, buf []byte) (int, error) {
	got := 0
	for got < len(buf) {
		n, err := s.Read(buf[got:])
		if err != nil {
			return got, err
		}
		got += n
	}
	return got, nil
}

func queuedBytes(s *UDPSession) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.rbuf)
	for _, q := range s.rq {
		n += len(q)
	}
	return n
}

// (a) 1000 messages through 10% loss: everything arrives, in order.
func TestUDPSessionLossyDelivery(t *testing.T) {
	a, b, stop := newPipePair(pipeOpts{loss: 0.10, retransmitEvery: 2 * time.Millisecond, maxTries: 50})
	defer stop()

	const n = 1000
	msg := func(i int) []byte { return []byte(fmt.Sprintf("msg-%04d payload", i)) }
	total := 0
	for i := 0; i < n; i++ {
		total += len(msg(i))
	}
	go func() {
		for i := 0; i < n; i++ {
			if _, err := a.Write(msg(i)); err != nil {
				return
			}
		}
	}()
	got := readN(t, b, total)
	off := 0
	for i := 0; i < n; i++ {
		m := msg(i)
		if !bytes.Equal(got[off:off+len(m)], m) {
			t.Fatalf("message %d out of order/wrong: %q", i, got[off:off+len(m)])
		}
		off += len(m)
	}
}

// (b) reordering → in-order delivery.
func TestUDPSessionReorder(t *testing.T) {
	a, b, stop := newPipePair(pipeOpts{reorder: 0.5, retransmitEvery: 2 * time.Millisecond, maxTries: 50})
	defer stop()

	payload := bytes.Repeat([]byte("abcdefghij"), 500) // 5000 B → several datagrams
	go func() {
		for off := 0; off < len(payload); {
			end := off + udpMaxPayload
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := a.Write(payload[off:end]); err != nil {
				return
			}
			off = end
		}
	}()
	got := readN(t, b, len(payload))
	if !bytes.Equal(got, payload) {
		t.Fatal("reordered stream reassembled incorrectly")
	}
}

// (c) 6 consecutive losses of the same packet → retry exhaustion.
func TestUDPSessionRetryExhaustion(t *testing.T) {
	a, _, stop := newPipePair(pipeOpts{loss: 1.0, retransmitEvery: time.Millisecond, maxTries: 5})
	defer stop()

	var err error
	for i := 0; i < 100; i++ {
		if _, err = a.Write([]byte("x")); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrConnLost) {
		t.Fatalf("err = %v, want ErrConnLost", err)
	}
}

// (d) duplicated datagrams are delivered exactly once.
func TestUDPSessionDuplicateOnce(t *testing.T) {
	a, b, stop := newPipePair(pipeOpts{dup: 1.0, retransmitEvery: 2 * time.Millisecond, maxTries: 50})
	defer stop()

	const n = 100
	msg := []byte("dup-delivery")
	go func() {
		for i := 0; i < n; i++ {
			if _, err := a.Write(msg); err != nil {
				return
			}
		}
	}()
	got := readN(t, b, n*len(msg))
	if bytes.Count(got, msg) != n {
		t.Fatalf("delivered %d copies, want %d", bytes.Count(got, msg), n)
	}
	time.Sleep(50 * time.Millisecond) // let strays (if any) surface
	if q := queuedBytes(b); q != 0 {
		t.Fatalf("%d stray bytes delivered", q)
	}
}

// (e) a seq far beyond highWater+64 is dropped, never delivered.
func TestUDPSessionFarAheadDropped(t *testing.T) {
	a, b, stop := newPipePair(pipeOpts{})
	defer stop()

	// craft a valid packet whose data seq is 100 ahead of the stream
	a.mu.Lock()
	d := a.packLocked(100, 0, []byte("too far ahead"))
	a.mu.Unlock()
	if err := b.HandleDatagram(d); err != nil {
		t.Fatal(err)
	}
	if q := queuedBytes(b); q != 0 {
		t.Fatalf("far-ahead packet delivered (%d bytes)", q)
	}
	// normal traffic still works
	if _, err := a.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, b, 5); string(got) != "hello" {
		t.Fatalf("got %q", got)
	}
}

// idle sessions keep the path alive with tracked empty pings.
func TestUDPSessionIdlePing(t *testing.T) {
	_, b, stop := newPipePair(pipeOpts{pingEvery: 5 * time.Millisecond, retransmitEvery: 2 * time.Millisecond})
	defer stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		hw := b.highWater
		b.mu.Unlock()
		if hw != ^uint32(0) {
			return // ping advanced the stream
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no idle ping observed")
}
