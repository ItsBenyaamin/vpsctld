package client

import (
	"bytes"
	"net"
	"testing"

	"vpscontroller/internal/hardening"
	"vpscontroller/internal/protocol"
)

// bindingPipe is a net.Conn that supplies the channel binding a hardened
// stream needs, standing in for a Noise or TLS transport.
type bindingPipe struct{ net.Conn }

func (bindingPipe) ChannelBinding() []byte { return bytes.Repeat([]byte{0x5a}, 32) }

// TestEnableHardenedObservable pins the client-side answer to "did hf1
// actually engage?": no cap leaves the connection legacy, the cap switches
// it once, and Session.Hardened reports the result.
func TestEnableHardenedObservable(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()

	rw := hardening.Wrap(bindingPipe{local})
	s := &Session{rw: rw}

	if s.Hardened() {
		t.Fatal("fresh session reports hardened")
	}
	if err := enableHardened(rw, nil); err != nil {
		t.Fatalf("no caps: %v", err)
	}
	if s.Hardened() {
		t.Fatal("session hardened without the cap")
	}
	if err := enableHardened(rw, []string{protocol.CapHardened}); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !s.Hardened() {
		t.Fatal("session did not report hardened after enable")
	}
	// A second call is a no-op, not an error (retries can replay the path).
	if err := enableHardened(rw, []string{protocol.CapHardened}); err != nil {
		t.Fatalf("second enable: %v", err)
	}
}

// TestEnableHardenedNeedsBinding proves the client refuses to switch on a
// transport that cannot derive a binding: both ends must agree exactly, and
// guessing would desynchronise the stream.
func TestEnableHardenedNeedsBinding(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()

	rw := hardening.Wrap(local)
	if err := enableHardened(rw, []string{protocol.CapHardened}); err == nil {
		t.Fatal("enabled hardened framing without a channel binding")
	}
	if (&Session{rw: rw}).Hardened() {
		t.Fatal("session reports hardened after a failed enable")
	}
}
