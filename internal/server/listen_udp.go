package server

import (
	"context"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/protocol"
)

// The always-on UDP branch (spec §5.5/§5.8, plan T14): a second socket
// alongside the mux — handshakes are bare msg1 datagrams (rate-limited 3/s
// per IP, answered before anything amplification-sized leaves), everything
// after is reliable seq/ack traffic demuxed by peer address.

// udpHSRate is new-handshake tokens per second per IP (spec §5.8).
const udpHSRate = 3

// ListenUDP binds addr ("0.0.0.0:port" in production — the firewall
// decides; "127.0.0.1:0" in tests) and serves UDP sessions until ctx ends.
func (c *Core) ListenUDP(ctx context.Context, addr string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	static, err := c.serverNoise()
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	tbl := &udpTable{m: make(map[string]*udpEntry)}
	lim := &udpHSLimiter{}
	go func() {
		<-ctx.Done()
		_ = pc.Close()
		tbl.closeAll()
	}()
	go c.udpReadLoop(ctx, pc, tbl, lim, static)
	go udpReaper(tbl)
	return pc, nil
}

type udpEntry struct {
	sess *noiseconn.UDPSession
	last atomic.Int64 // unix-nanos of the last accepted datagram
}

type udpTable struct {
	mu sync.Mutex
	m  map[string]*udpEntry
}

func (t *udpTable) get(key string) *udpEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[key]
}

func (t *udpTable) put(key string, e *udpEntry) *udpEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	if old := t.m[key]; old != nil {
		// Replaced by a fresh handshake — documented H3 residual: the key
		// is the peer's ip:port, so two devices behind one NAT mapped to
		// the same external port, or a replayed/spoofed well-formed msg1
		// arriving at a live session's address (the length gate excludes
		// garbage, not a captured real msg1), silently close the older
		// session. There is no authenticated client identity available at
		// this layer to key on instead — the first-frame HMAC only exists
		// after the handshake — so last-handshake-wins is the accepted
		// behavior.
		_ = old.sess.Close() // replaced by a fresh handshake
	}
	t.m[key] = e
	return e
}

func (t *udpTable) remove(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.m, key)
}

func (t *udpTable) reap(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, e := range t.m {
		if now.UnixNano()-e.last.Load() > int64(10*time.Minute) {
			_ = e.sess.Close()
			delete(t.m, k)
		}
	}
}

// closeAll terminates every session (shutdown).
func (t *udpTable) closeAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, e := range t.m {
		_ = e.sess.Close()
		delete(t.m, k)
	}
}

// udpReaper drops sessions idle for 10 minutes (spec §5.8 keepalive/idle).
func udpReaper(t *udpTable) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		t.reap(time.Now())
	}
}

// udpReadLoop demultiplexes datagrams: known peer → session, unknown peer →
// handshake attempt (rate-limited, silent on garbage).
func (c *Core) udpReadLoop(ctx context.Context, pc net.PacketConn, tbl *udpTable, lim *udpHSLimiter, static *noise.DHKey) {
	buf := make([]byte, 65536)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return // socket closed (ctx done)
		}
		d := append([]byte(nil), buf[:n]...)
		key := addr.String()
		if e := tbl.get(key); e != nil {
			e.last.Store(time.Now().UnixNano())
			if err := e.sess.HandleDatagram(d); err != nil {
				// Undecryptable on a live session. Only an exact-length IK
				// msg1 can be a re-sent handshake after msg2 loss (H3): a
				// bare IK msg1 is noiseconn.IKMsg1Len bytes, and any other
				// length is transit garbage an attacker injects to force
				// a rate-limited handshake burn on a live session. Wrong
				// length → silent drop, never re-answered.
				if len(d) == noiseconn.IKMsg1Len {
					c.udpHandshake(ctx, pc, addr, d, static, lim, tbl)
				}
			}
			continue
		}
		c.udpHandshake(ctx, pc, addr, d, static, lim, tbl)
	}
}

// udpHandshake runs the bare IK exchange for one datagram. allowNew gates
// the fresh-IP path (3/s); re-answers on a live session are rate-limited the
// same way so replayed msg1s cannot spam the CPU.
func (c *Core) udpHandshake(ctx context.Context, pc net.PacketConn, addr net.Addr, d []byte, static *noise.DHKey, lim *udpHSLimiter, tbl *udpTable) {
	// H1 (budget-blocked admission): while the global failure budget is
	// blocked, new handshakes are starved — UDP's identity proof only
	// exists after this handshake, so there is no cheap probe/legit split
	// here; legit clients fail over to a TLS transport where the identity
	// bypass applies. Silent (anti-amplification), and not recorded: a
	// blocked-state drop must not extend the block.
	if !c.budget.Allow() {
		return
	}
	if !lim.allow(addr.String()) {
		return
	}
	msg2, pub, key, hash, err := noiseconn.HandshakeDatagramServer(static, d)
	if err != nil {
		return // probe or garbage: silent (anti-amplification)
	}
	sess, err := noiseconn.NewUDPSession(key, func(b []byte) error {
		_, err := pc.WriteTo(b, addr)
		return err
	})
	if err != nil {
		return
	}
	e := &udpEntry{sess: sess}
	e.last.Store(time.Now().UnixNano())
	tbl.put(addr.String(), e) // before msg2: the client's first frame may beat it
	_, _ = pc.WriteTo(msg2, addr)
	go c.serveUDPSession(ctx, addr, tbl, e, hash, pub)
}

// serveUDPSession verifies the first sealed frame (the handshake HMAC,
// spec §5.8) then hands the stream to the shared ServeConn.
func (c *Core) serveUDPSession(ctx context.Context, addr net.Addr, tbl *udpTable, e *udpEntry, hash []byte, pub [32]byte) {
	defer tbl.remove(addr.String())
	defer e.sess.Close()

	type first struct {
		typ     protocol.Type
		payload []byte
		err     error
	}
	res := make(chan first, 1)
	go func() {
		typ, payload, err := protocol.ReadFrame(e.sess)
		res <- first{typ, payload, err}
	}()

	timer := time.NewTimer(time.Duration(c.cfg.HandshakeSec) * time.Second)
	defer timer.Stop()
	select {
	case r := <-res:
		if r.err != nil || r.typ != protocol.TypeResponse || !auth.Verify(c.verifier, hash, r.payload) {
			fw := newFrameWriter(e.sess)
			_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "authentication failed"})
			log.Printf("authentication failed from %s: udp first frame: %s",
				hostOf(addr.String()), challengeWhy(c.verifier, hash, r.typ, r.payload, r.err))
			c.authFail(hostOf(addr.String())) // H1: bare-IP key + global budget (was keyed ip:port, which matched no Allow check)
			return
		}
	case <-timer.C:
		return // silent: nothing proved, nothing amplified
	}
	// The first-frame HMAC is this transport's challenge equivalent:
	// clear both failure counters (spec §4 invariant 8), like the TLS
	// challenge path does.
	c.authSucceed(hostOf(addr.String()))
	_ = c.ServeConn(ctx, e.sess, ConnMeta{
		PassphraseOK: true, // HMAC(verifier, handshakeHash) proven above
		HasNoisePeer: true,
		NoisePeer:    pub,
		ClientIP:     hostOf(addr.String()),
	})
}

// udpHSLimiter is the per-IP 3-new-handshakes/s token bucket (spec §5.8).
type udpHSLimiter struct {
	mu sync.Mutex
	m  map[string]*udpHSToken
}

type udpHSToken struct {
	tokens float64
	last   time.Time
}

// limiterMaxIPs bounds the per-IP table. Over the cap the OLDEST entries are
// evicted (last-touched first) — never a wholesale reset: trashing every
// honest client's token bucket at once is exactly what an attacker rotating
// spoofed source IPs wants (H2). Eviction is O(n) worst case but only
// runs on inserts past the cap, and churn tweens tables below ~4096 entries.
const limiterMaxIPs = 4096

func (l *udpHSLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = make(map[string]*udpHSToken)
	}
	if len(l.m) >= limiterMaxIPs {
		if _, ok := l.m[key]; !ok {
			l.evictOldestLocked()
		}
	}
	now := time.Now()
	e := l.m[key]
	if e == nil {
		e = &udpHSToken{tokens: udpHSRate, last: now}
		l.m[key] = e
	}
	e.tokens += now.Sub(e.last).Seconds() * udpHSRate
	if e.tokens > udpHSRate {
		e.tokens = udpHSRate
	}
	e.last = now
	if e.tokens < 1 {
		return false
	}
	e.tokens--
	return true
}

// evictOldestLocked drops the entry with the oldest last-touched stamp.
// Worst-case O(n) per insert at the cap, once per new-IP insert — bounded by
// limiterMaxIPs and never called for an existing key.
func (l *udpHSLimiter) evictOldestLocked() {
	var oldest string
	var oldestAt time.Time
	first := true
	for k, e := range l.m {
		if first || e.last.Before(oldestAt) {
			oldest, oldestAt, first = k, e.last, false
		}
	}
	if oldest != "" {
		delete(l.m, oldest)
	}
}
