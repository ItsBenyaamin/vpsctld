package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

// branchHandler is the hook shape for the non-raw TCP protocols behind the
// same TLS endpoint: WebSocket, gRPC, HTTP
// one-shot. Each task registers its branch with setBranch* in
// init(); a nil branch means the mux closes matching connections
// immediately. Handlers receive the connection plus a bufio.Reader that
// already holds peeked classification bytes, and must manage their own
// deadlines (the handshake-window deadline is still armed on conn).
type branchHandler func(c *Core, ctx context.Context, conn net.Conn, br *bufio.Reader) error

const (
	// branchMagic is the raw-branch classifier written by the client
	// immediately after the handshake: the mux never guesses from the
	// first byte whether to run TLS — a pre-classification probe sees only
	// 0x16 or this magic, nothing else is answered.
	branchMagic = "VPSCT\x01"
)

// bufConn continues reading from a bufio.Reader that already holds peeked
// bytes (mux classification).
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

// TLSConn exposes the handshake-bearing connection so hardened framing can
// key its channel binding from the TLS exporter (both ends compute it).
func (b *bufConn) TLSConn() *tls.Conn {
	if tc, ok := b.Conn.(*tls.Conn); ok {
		return tc
	}
	return nil
}

// proxiedConn reports the PROXY-derived client address as its RemoteAddr so
// every downstream consumer (per-IP caps, throttle keys, ConnMeta.ClientIP
// in the TLS/ws/grpc/http branches) keys on the real client instead of the
// local proxy.
type proxiedConn struct {
	net.Conn
	ip string
}

type proxiedAddr struct{ ip string }

// proxyV2Sig is the 12-byte PROXY protocol v2 signature.
var proxyV2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

// Branches are written once in production (init) but tests swap them while
// connections are in flight — an RWMutex keeps the race detector happy.
var (
	branchMu   sync.RWMutex
	branchWS   branchHandler
	branchGRPC branchHandler
	branchHTTP branchHandler
	branchWSN  branchHandler
)

func setBranchWS(h branchHandler) {
	branchMu.Lock()
	branchWS = h
	branchMu.Unlock()
}

func setBranchGRPC(h branchHandler) {
	branchMu.Lock()
	branchGRPC = h
	branchMu.Unlock()
}

func setBranchHTTP(h branchHandler) {
	branchMu.Lock()
	branchHTTP = h
	branchMu.Unlock()
}

func setBranchWSN(h branchHandler) {
	branchMu.Lock()
	branchWSN = h
	branchMu.Unlock()
}

func getBranchWS() branchHandler {
	branchMu.RLock()
	defer branchMu.RUnlock()
	return branchWS
}

func getBranchGRPC() branchHandler {
	branchMu.RLock()
	defer branchMu.RUnlock()
	return branchGRPC
}

func getBranchHTTP() branchHandler {
	branchMu.RLock()
	defer branchMu.RUnlock()
	return branchHTTP
}

func getBranchWSN() branchHandler {
	branchMu.RLock()
	defer branchMu.RUnlock()
	return branchWSN
}

// ListenMux runs the single TCP listener that carries all four TCP
// protocols and returns it. port 0 is supported (tests).
func (c *Core) ListenMux(ctx context.Context, dataDir, bind string, port int) (net.Listener, error) {
	tlsCfg, err := tlsServerConfig(dataDir, false)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			enableTCPKeepAlive(conn)
			go c.handleConn(ctx, conn, tlsCfg)
		}
	}()
	return ln, nil
}

// tcpKeepAlivePeriod is the idle time before the kernel probes a peer. A
// vanished client (power loss, dropped Wi-Fi) then turns into a read error
// instead of leaving a half-open socket holding the single session slot until
// the app-level idle timeout.
const tcpKeepAlivePeriod = 30 * time.Second

// enableTCPKeepAlive arms kernel keepalive probes on an accepted connection.
// Best-effort: transports without support (wrapped conns, tests) are ignored.
func enableTCPKeepAlive(conn net.Conn) {
	type keepAliver interface {
		SetKeepAlive(bool) error
		SetKeepAlivePeriod(time.Duration) error
	}
	if ka, ok := conn.(keepAliver); ok {
		_ = ka.SetKeepAlive(true)
		_ = ka.SetKeepAlivePeriod(tcpKeepAlivePeriod)
	}
}

func (c *Core) handleConn(ctx context.Context, conn net.Conn, tlsCfg *tls.Config) {
	defer conn.Close()

	// 1: concurrent caps — cheapest check first. Keyed on the
	// SOCKET host: a PROXY-derived client is by definition loopback, and
	// loopback keys only enforce the global cap (a per-IP cap there would
	// starve every legitimate client behind the proxy — review Critical #1).
	host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if host == "" {
		host = conn.RemoteAddr().String()
	}
	if !c.enterConn(host) {
		return
	}
	defer c.leaveConn(host)

	// 2: handshake-window semaphore — bounded wait, then drop. Acquired
	// BEFORE the classification peek so silent peers still occupy a slot
	// (they hold the window open, which is exactly what the cap bounds).
	release, ok := c.acquireHandshake()
	if !ok {
		return
	}
	defer release()
	// The slot covers classification + TLS handshake only, so slow session
	// work can never starve new connections' admission.

	// 3: bounded classification window.
	handshakeWindow := time.Duration(c.cfg.HandshakeSec) * time.Second
	if handshakeWindow <= 0 {
		handshakeWindow = 5 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(handshakeWindow))

	br := bufio.NewReader(conn)
	// PROXY v2 is honoured only for loopback peers AND when this server is
	// configured to sit behind a reverse proxy. Elsewhere a local process
	// could spoof any client address for throttle/cap accounting.
	allowPROXY := c.cfg != nil && c.cfg.ReverseProxy
	remote := probePROXY(br, conn, allowPROXY)
	if remote != host {
		// PROXY-derived client: every downstream accounting key (throttle,
		// ConnMeta.ClientIP) must see the real client, not the local proxy
		// otherwise one attacker's failures throttle every client sharing
		// the proxy address.
		conn = &proxiedConn{Conn: conn, ip: remote}
	}

	// 4: per-IP throttle (handshake failures burn attempts). Loopback keys
	// skip it: without the exception, 5 garbage probes through nginx lock
	// out every legitimate client. The global auth budget deliberately does
	// NOT drop here: while it is blocked, only peers that prove an
	// allowlisted identity get past ServeConn.
	if !isLoopback(remote) && !c.throttle.Allow(remote) {
		return
	}

	first, err := br.Peek(1)
	if err != nil {
		return
	}
	bc := &bufConn{Conn: conn, r: br}

	switch {
	case first[0] == 0x16: // TLS handshake record
		tlsConn := tls.Server(bc, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			c.authFail(remote) // unified helper — adds the global budget burn
			log.Printf("authentication failed from %s: %v", remote, err)
			return
		}
		release() // window free before the session runs
		c.classifyTLS(ctx, tlsConn)
	case isHTTPMethod(first[0]):
		release()
		// Cleartext WebSocket upgrade: GET <ws-path> on the
		// cleartext path is the Noise-WebSocket branch; everything else
		// stays the http one-shot. The trailing space keeps a longer path
		// with the same prefix out.
		wsPrefix := "GET " + c.wsPath() + " "
		if first[0] == 'G' && bytes.HasPrefix(peekOr(br, len(wsPrefix)), []byte(wsPrefix)) {
			if !c.protoAllowed("wsn") {
				c.dropProtocol("wsn", remote)
				return
			}
			if h := getBranchWSN(); h != nil {
				_ = h(c, ctx, bc, br)
			}
			return
		}
		if !c.protoAllowed("http") {
			c.dropProtocol("http", remote)
			return
		}
		h := getBranchHTTP()
		if h == nil {
			return
		}
		_ = h(c, ctx, bc, br)
	default:
		// Unknown byte: closed, never attempted as TLS. Distinguishing
		// "garbage" from "valid ClientHello" is observable at the TLS layer
		// anyway — the non-guessing rule buys enumeration resistance only.
		// The attempt still burns throttle + budget: the peer stays
		// silent-close with zero bytes written, so enumeration is unchanged
		// only the accounting gap the audit flagged is closed.
		c.authFail(remote)
		return
	}
}

// classifyTLS routes a completed TLS connection by what follows the
// handshake: the raw-branch magic → frame protocol, HTTP/2 preface → gRPC,
// GET/other HTTP verbs → ws/http branches, anything else → closed.
//
// Classification reads the DECRYPTED stream: post-handshake bytes are TLS
// application data, so peeking the raw socket would only ever see record
// headers. raw wraps the decrypted view so every buffered byte classification
// pulled in stays readable by the branch or ServeConn. The magic check runs
// first: it needs exactly len(branchMagic) bytes (one client write), so a raw
// client waiting for the Challenge is never stalled in a wider peek — a fill
// that blocks to the deadline would poison the reader.
func (c *Core) classifyTLS(ctx context.Context, tlsConn *tls.Conn) {
	tbr := bufio.NewReader(tlsConn)
	raw := &bufConn{Conn: tlsConn, r: tbr}
	remote := hostOf(tlsConn.RemoteAddr().String())
	if bytes.HasPrefix(peekOr(tbr, len(branchMagic)), []byte(branchMagic)) {
		if !c.protoAllowed("tcp") {
			c.dropProtocol("tcp", remote)
			return
		}
		if _, err := tbr.Discard(len(branchMagic)); err != nil {
			return
		}
		// No certificate: the bootstrap enroll path still proceeds (the
		// passphrase challenge gates it in ServeConn); a certless non-enroll
		// session dies at the identity gate before any handler runs.
		_ = c.ServeConn(ctx, raw, connMetaFromTLS(tlsConn))
		return
	}
	if p, err := tbr.Peek(14); err == nil && bytes.Equal(p, []byte("PRI * HTTP/2.0")) {
		if !c.protoAllowed("grpc") {
			c.dropProtocol("grpc", remote)
			return
		}
		h := getBranchGRPC()
		if h == nil {
			return
		}
		_ = h(c, ctx, raw, tbr)
		return
	}
	first, err := tbr.Peek(1)
	if err != nil {
		return
	}
	switch {
	case first[0] == 'G': // GET → WebSocket upgrade branch (ws, or TLS-carried wsn)
		// Pass when either carriage is allowed; serveWS gates the exact
		// kind (plain ws vs Noise wsn) once the upgrade headers are read.
		if !c.protoAllowed("ws") && !c.protoAllowed("wsn") {
			c.dropProtocol("ws", remote)
			return
		}
		h := getBranchWS()
		if h == nil {
			return
		}
		_ = h(c, ctx, raw, tbr)
	case isHTTPMethod(first[0]): // POST/HEAD/… → HTTP one-shot branch
		if !c.protoAllowed("http") {
			c.dropProtocol("http", remote)
			return
		}
		h := getBranchHTTP()
		if h == nil {
			return
		}
		_ = h(c, ctx, raw, tbr)
	default:
		// nothing else is a valid post-handshake prefix — close
	}
}

func peekOr(br *bufio.Reader, n int) []byte {
	p, _ := br.Peek(n)
	return p
}

func isHTTPMethod(b byte) bool {
	switch b {
	case 'P', 'G', 'H', 'D', 'O', 'C', 'T': // POST PUT GET HEAD DELETE OPTIONS CONNECT TRACE
		return true
	}
	return false
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func (p *proxiedConn) RemoteAddr() net.Addr { return proxiedAddr{ip: p.ip} }

func (a proxiedAddr) Network() string { return "tcp" }
func (a proxiedAddr) String() string  { return a.ip }

func (c *Core) enterConn(host string) bool {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if c.total >= c.cfg.MaxConnections {
		return false
	}
	// Loopback is one shared key behind a same-host proxy: only the global
	// cap applies (review Critical #1 — a per-IP cap there starves every
	// legitimate client of the 4 slots).
	if !isLoopback(host) && c.conns[host] >= c.cfg.MaxConnectionsPerIP {
		return false
	}
	c.total++
	c.conns[host]++
	return true
}

func (c *Core) leaveConn(host string) {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	c.total--
	if n := c.conns[host]; n <= 1 {
		delete(c.conns, host)
	} else {
		c.conns[host] = n - 1
	}
}

func (c *Core) acquireHandshake() (func(), bool) {
	select {
	case c.hsSem <- struct{}{}:
		n := c.hsAct.Add(1)
		for {
			peak := c.hsPeak.Load()
			if n <= peak || c.hsPeak.CompareAndSwap(peak, n) {
				break
			}
		}
		// Idempotent: handleConn frees the slot before the session runs AND
		// on every exit path via defer — a second receive would wedge the
		// goroutine and steal another connection's slot.
		var once sync.Once
		return func() {
			once.Do(func() {
				<-c.hsSem
				c.hsAct.Add(-1)
			})
		}, true
	default:
		return nil, false
	}
}

// probePROXY consumes a PROXY protocol v2 header when allowed, it arrives
// from loopback, and the server is configured for a reverse proxy (nginx on
// the same host). The socket address is authoritative everywhere
// else; forwarded headers on the public socket are never trusted.
func probePROXY(br *bufio.Reader, conn net.Conn, allow bool) string {
	socketHost := func() string {
		host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		if err != nil {
			return conn.RemoteAddr().String()
		}
		return host
	}
	if !allow || !isLoopback(socketHost()) {
		return socketHost()
	}
	// Only a PROXY v2 header can begin with \r — a TLS/HTTP/garbage client
	// that sends fewer than 12 bytes is never held waiting for more.
	if first, err := br.Peek(1); err != nil || first[0] != '\r' {
		return socketHost()
	}
	if sig, err := br.Peek(len(proxyV2Sig)); err != nil || !bytes.Equal(sig, proxyV2Sig) {
		return socketHost()
	}
	head, err := br.Peek(16) // sig(12) + ver/cmd + fam/proto + addr length
	if err != nil {
		return socketHost()
	}
	if head[12]>>4 != 2 { // not version 2
		return socketHost()
	}
	total := 16 + int(binary.BigEndian.Uint16(head[14:16]))
	// Peek only the fixed part of the header — 16B plus at most a 36B
	// address block. The advertised length may also carry TLVs far past the
	// reader's buffer, and Peek(total) would then fail for every client
	// behind the proxy, silently falling back to the socket's loopback
	// address and losing per-IP throttle/cap accounting. Discard still
	// consumes the whole header either way.
	full, err := br.Peek(16 + min(total-16, 36))
	if err != nil {
		return socketHost()
	}
	if _, err := br.Discard(total); err != nil {
		return socketHost()
	}
	if full[12]&0x0F != 1 { // LOCAL or unknown command → socket address
		return socketHost()
	}
	switch {
	case full[13]>>4 == 1 && len(full) >= 16+12: // AF_INET: src(4) dst(4) ports(4)
		return net.IP(full[16:20]).String()
	case full[13]>>4 == 2 && len(full) >= 16+36: // AF_INET6: src(16) dst(16) ports(4)
		return net.IP(full[16:32]).String()
	}
	return socketHost()
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
