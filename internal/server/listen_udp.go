package server

import (
	"log"
	"context"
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
				// undecryptable on a live session: likely a re-sent bare
				// msg1 after msg2 loss — re-answer, rate-limited
				c.udpHandshake(ctx, pc, addr, d, static, lim, tbl)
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
			log.Printf("authentication failed from %s", hostOf(addr.String()))
			c.throttle.Fail(addr.String())
			return
		}
	case <-timer.C:
		return // silent: nothing proved, nothing amplified
	}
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

func (l *udpHSLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = make(map[string]*udpHSToken)
	}
	if len(l.m) > 4096 {
		// ponytail: reset beats scanning for idle IPs — bounded either way
		l.m = make(map[string]*udpHSToken)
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
