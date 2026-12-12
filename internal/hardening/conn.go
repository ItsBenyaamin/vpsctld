// Package hardening wraps a transport so it can switch to hardened AEAD
// framing after the session is authenticated. The wrapper is created at dial
// time (client) or accept time (server) and passes every byte through
// unchanged until Enable is called — both peers enable it at the same point in
// the exchange (immediately after the server's Ack), so no extra round trip or
// wire change is needed.
package hardening

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"vpscontroller/internal/noiseconn"
)

// Conn is an io.ReadWriteCloser that starts as a passthrough and can be
// upgraded to hardened framing once both ends agree.
type Conn struct {
	rw io.ReadWriteCloser

	mu  sync.RWMutex
	hs  *noiseconn.HardenedStream
	err error
}

// Wrap returns c wrapped for a possible later upgrade. Wrapping is cheap and
// byte-transparent: every call forwards to the original connection.
func Wrap(rw io.ReadWriteCloser) *Conn {
	if c, ok := rw.(*Conn); ok {
		return c
	}
	return &Conn{rw: rw}
}

// Enabled reports whether the connection has switched to hardened framing.
func (c *Conn) Enabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hs != nil
}

// Binding returns the channel binding this connection can key hardened frames
// from, or an error when the transport provides none.
func (c *Conn) Binding() ([]byte, error) { return BindingOf(c.rw) }

// Enable switches the connection to hardened framing. It is a no-op when
// already enabled. initiator identifies the client half.
func (c *Conn) Enable(initiator bool, opt noiseconn.HardenedOptions) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hs != nil {
		return nil
	}
	if c.err != nil {
		return c.err
	}
	binding, err := BindingOf(c.rw)
	if err != nil {
		c.err = err
		return err
	}
	hs, err := noiseconn.NewHardenedStream(c.rw, binding, initiator, opt)
	if err != nil {
		c.err = err
		return err
	}
	c.hs = hs
	return nil
}

// Read forwards to the hardened stream once enabled.
func (c *Conn) Read(p []byte) (int, error) {
	c.mu.RLock()
	hs := c.hs
	c.mu.RUnlock()
	if hs != nil {
		return hs.Read(p)
	}
	return c.rw.Read(p)
}

// Write forwards to the hardened stream once enabled.
func (c *Conn) Write(p []byte) (int, error) {
	c.mu.RLock()
	hs := c.hs
	c.mu.RUnlock()
	if hs != nil {
		return hs.Write(p)
	}
	return c.rw.Write(p)
}

// Close closes the underlying transport.
func (c *Conn) Close() error { return c.rw.Close() }

// SetReadDeadline forwards a read deadline to the underlying transport.
func (c *Conn) SetReadDeadline(t time.Time) error {
	if d, ok := c.rw.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

// SetWriteDeadline forwards a write deadline to the underlying transport.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.rw.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}

// LocalAddr and RemoteAddr keep the wrapper a net.Conn so the existing
// deadline handling in the client keeps working.
func (c *Conn) LocalAddr() net.Addr {
	if n, ok := c.rw.(net.Conn); ok {
		return n.LocalAddr()
	}
	return DummyAddr{Net: "vpsctl", Addr: "local"}
}

// RemoteAddr reports the peer address when the transport has one.
func (c *Conn) RemoteAddr() net.Addr {
	if n, ok := c.rw.(net.Conn); ok {
		return n.RemoteAddr()
	}
	return DummyAddr{Net: "vpsctl", Addr: "remote"}
}

// SetDeadline forwards both deadlines. A transport that is not a net.Conn
// but exposes the halves separately still gets each one, so the session
// windows are not silently lost.
func (c *Conn) SetDeadline(t time.Time) error {
	if n, ok := c.rw.(net.Conn); ok {
		return n.SetDeadline(t)
	}
	rerr := c.SetReadDeadline(t)
	werr := c.SetWriteDeadline(t)
	if rerr != nil {
		return rerr
	}
	return werr
}

// ErrNoBinding reports a transport that cannot supply a channel binding.
var ErrNoBinding = errors.New("hardening: transport provides no channel binding")

// BindingOf extracts a channel binding both peers can compute:
// - a hardened Conn exposes its underlying binding,
// - a Noise stream exposes its handshake hash,
// - a TLS connection exposes a TLS 1.3 exporter value.
func BindingOf(rw io.ReadWriteCloser) ([]byte, error) {
	if c, ok := rw.(*Conn); ok {
		return c.Binding()
	}
	if b, ok := rw.(interface{ ChannelBinding() []byte }); ok {
		if v := b.ChannelBinding(); len(v) > 0 {
			return append([]byte(nil), v...), nil
		}
	}
	if t, ok := tlsConn(rw); ok {
		st := t.ConnectionState()
		if st.Version >= tls.VersionTLS13 {
			// The exporter label is fixed: both ends derive the same bytes and
			// it is bound to this handshake, so it cannot be replayed onto a
			// different connection.
			if out, err := st.ExportKeyingMaterial("EXPORTER-vpsctl-hf1", nil, 32); err == nil {
				return out, nil
			}
		}
	}
	return nil, ErrNoBinding
}

// tlsConn finds a *tls.Conn behind the common wrappers used by the transports.
func tlsConn(rw io.ReadWriteCloser) (*tls.Conn, bool) {
	switch v := rw.(type) {
	case *tls.Conn:
		return v, true
	case interface{ TLSConn() *tls.Conn }:
		if c := v.TLSConn(); c != nil {
			return c, true
		}
	}
	return nil, false
}

// DummyAddr is a placeholder net.Addr for transports without real
// addresses. Net is reported by Network; Addr by String. (The field
// cannot be named Network: that name belongs to the method.)
type DummyAddr struct {
	Net  string
	Addr string
}

func (d DummyAddr) Network() string { return d.Net }
func (d DummyAddr) String() string  { return d.Addr }
