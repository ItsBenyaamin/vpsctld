package server

import (
	"bytes"
	"context"
	"net"
	"testing"

	"vpscontroller/internal/hardening"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/protocol"
)

// bindConn is a net.Conn that also supplies a channel binding — what hardened
// framing keys from. A bare net.Pipe has none, so both ends get this.
type bindConn struct {
	net.Conn
	b []byte
}

func (c bindConn) ChannelBinding() []byte { return c.b }

// With hardened framing enabled, the server advertises hf1 in its Ack and both
// ends switch at that exact point: everything after the Ack is AEAD-framed and
// the session still works end to end.
func TestServeConnHardenedFraming(t *testing.T) {
	c, dev := testCore(t)
	c.cfg.Hardened = true
	binding := []byte("unit-test-channel-binding-material!!")
	srv, cli := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- c.ServeConn(context.Background(), bindConn{srv, binding},
			ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	}()

	cc := hardening.Wrap(bindConn{cli, binding})
	challenge(t, cc)
	hello(t, cc, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "echo hardened; exit 0"})

	typ, payload := readFrameT(t, cc)
	if typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}
	if !protocol.HasCap(protocol.DecodeAck(payload).Caps, protocol.CapHardened) {
		t.Fatal("server did not advertise hardened framing")
	}
	if err := cc.Enable(true, noiseconn.DefaultHardenedOptions()); err != nil {
		t.Fatalf("enable hardened: %v", err)
	}
	if !cc.Enabled() {
		t.Fatal("wrapper reports hardened off after Enable")
	}

	var out []byte
	readUntil(t, cc, &out, func(tp protocol.Type, _ []byte) bool {
		return tp == protocol.TypeExit
	})
	if !bytes.Contains(out, []byte("hardened")) {
		t.Fatalf("stdout over hardened framing = %q", out)
	}
	if err := <-done; err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

// Without the config switch the wire stays legacy: no cap, no switch — an
// unmodified client (and the deployed daemon's protocol) keeps working.
func TestServeConnNoHardenedCapByDefault(t *testing.T) {
	c, dev := testCore(t)
	binding := []byte("unit-test-channel-binding-material!!")
	srv, cli := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- c.ServeConn(context.Background(), bindConn{srv, binding},
			ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	}()

	cc := hardening.Wrap(bindConn{cli, binding})
	challenge(t, cc)
	hello(t, cc, protocol.Hello{Session: "run", OpID: hexOpID(t), Cmd: "exit 0"})
	typ, payload := readFrameT(t, cc)
	if typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x", typ)
	}
	if caps := protocol.DecodeAck(payload).Caps; len(caps) != 0 {
		t.Fatalf("caps advertised with hardened off: %v", caps)
	}
	if cc.Enabled() {
		t.Fatal("wrapper switched to hardened framing without a cap")
	}
	var out []byte
	readUntil(t, cc, &out, func(tp protocol.Type, _ []byte) bool {
		return tp == protocol.TypeExit
	})
	if err := <-done; err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}
