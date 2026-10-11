package noiseconn

import (
	"testing"
)

// TestIKMsg1Len pins the exact wire length of an IK msg1 for this suite: the
// UDP re-answer gate (listen_udp.go, H3) keys on noiseconn.IKMsg1Len. If the
// handshake ever changes shape, this test fails first and forces the gate
// constant to be revisited — it must never silently drift.
func TestIKMsg1Len(t *testing.T) {
	ck, sk := genKey(t), genKey(t)
	msg1, _, err := HandshakeDatagramClient(&ck, pub32(sk))
	if err != nil {
		t.Fatalf("client msg1: %v", err)
	}
	if len(msg1) != IKMsg1Len {
		t.Fatalf("IK msg1 is %d bytes, constant says %d — update IKMsg1Len and audit the UDP re-answer gate", len(msg1), IKMsg1Len)
	}
}
