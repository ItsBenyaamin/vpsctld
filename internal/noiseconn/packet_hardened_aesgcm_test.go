//go:build aesgcm

package noiseconn

import (
	"bytes"
	"testing"
)

func TestHardenedPacketAESGCM(t *testing.T) {
	p, err := NewPacket(testKey(t), CodecAESGCM)
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("a"), 4096)
	frame, err := p.Seal(9, 4096, plain, []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	out, seq, off, err := p.Open(frame)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatal("payload mismatch")
	}
	if seq != 9 || off != 4096 {
		t.Fatalf("seq/off = %d/%d", seq, off)
	}
}

func TestHardenedPacketAESGCMCodecMismatch(t *testing.T) {
	chacha, err := NewPacket(testKey(t), CodecChaChaPoly)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := chacha.Seal(1, 0, []byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	aes, err := NewPacket(testKey(t), CodecAESGCM)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := aes.Open(frame); err == nil {
		t.Fatal("expected codec mismatch")
	}
}
