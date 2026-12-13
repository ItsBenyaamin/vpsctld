package noiseconn

import (
	"bytes"
	"errors"
	"testing"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

func TestHardenedPacketRoundTrip(t *testing.T) {
	p, err := NewPacket(testKey(t), CodecChaChaPoly)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("hardened packet payload")
	frame, err := p.Seal(7, 42, plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != pktOverhead+len(plain) {
		t.Fatalf("frame len = %d, want %d", len(frame), pktOverhead+len(plain))
	}
	out, seq, off, err := p.Open(frame)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatalf("payload = %q, want %q", out, plain)
	}
	if seq != 7 || off != 42 {
		t.Fatalf("seq/off = %d/%d, want 7/42", seq, off)
	}
}

func TestHardenedPacketPadStripped(t *testing.T) {
	p, err := NewPacket(testKey(t), CodecChaChaPoly)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := p.Seal(3, 10, []byte("short"), []byte{0xAA, 0xBB, 0xCC})
	if err != nil {
		t.Fatal(err)
	}
	out, _, off, err := p.Open(frame)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "short" {
		t.Fatalf("pad leaked into plaintext: %q", out)
	}
	if off != 10 {
		t.Fatalf("off = %d, want 10", off)
	}
}

func TestHardenedPacketTamperRejected(t *testing.T) {
	p, err := NewPacket(testKey(t), CodecChaChaPoly)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := p.Seal(1, 0, []byte("data"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Flip one ciphertext byte.
	bad := append([]byte(nil), frame...)
	bad[len(bad)-1] ^= 0xFF
	if _, _, _, err := p.Open(bad); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	// Flip a pad-length header byte (authenticated as additional data).
	bad2 := append([]byte(nil), frame...)
	bad2[17] = 4
	if _, _, _, err := p.Open(bad2); err == nil {
		t.Fatal("tampered header accepted")
	}
}

func TestHardenedPacketCodecMismatch(t *testing.T) {
	// An unknown codec byte is refused at construction...
	if _, err := NewPacket(testKey(t), PacketCodec(99)); !errors.Is(err, ErrCodecUnsupported) {
		t.Fatalf("unknown codec err = %v, want ErrCodecUnsupported", err)
	}
	// ...and a frame carrying one fails to open.
	chacha, err := NewPacket(testKey(t), CodecChaChaPoly)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := chacha.Seal(5, 0, []byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), frame...)
	bad[4] = 99 // codec byte in the authenticated header
	if _, _, _, err := chacha.Open(bad); err == nil {
		t.Fatal("expected codec mismatch error")
	}
}

func TestHardenedPacketShortFrame(t *testing.T) {
	p, err := NewPacket(testKey(t), CodecChaChaPoly)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := p.Open([]byte{0, 0, 0, 1}); err == nil {
		t.Fatal("expected short-frame error")
	}
}
