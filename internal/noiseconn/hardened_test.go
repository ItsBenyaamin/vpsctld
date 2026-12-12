package noiseconn

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestDeriveHardenedKeysDistinct(t *testing.T) {
	binding := []byte("channel-binding-32-bytes-long!!!")
	c2s, s2c, err := DeriveHardenedKeys(binding)
	if err != nil {
		t.Fatal(err)
	}
	if len(c2s) != 32 || len(s2c) != 32 {
		t.Fatalf("key sizes = %d/%d", len(c2s), len(s2c))
	}
	if bytes.Equal(c2s, s2c) {
		t.Fatal("direction keys must differ")
	}
	// Determinism: both peers derive the same pair.
	c2s2, s2c2, err := DeriveHardenedKeys(append([]byte(nil), binding...))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c2s, c2s2) || !bytes.Equal(s2c, s2c2) {
		t.Fatal("key derivation is not deterministic")
	}
	// A different binding must not produce the same keys.
	other, _, err := DeriveHardenedKeys([]byte("another-binding-value-32-bytes!!"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(c2s, other) {
		t.Fatal("different bindings produced the same key")
	}
	if _, _, err := DeriveHardenedKeys(nil); err == nil {
		t.Fatal("empty binding accepted")
	}
}

func TestHardenedStreamRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	binding := []byte("test-binding-material-1234567890")
	opt := DefaultHardenedOptions()
	opt.RateBytesPerSec = 0 // no pacing in the unit test
	opt.PadMax = 8

	cli, err := NewHardenedStream(a, binding, true, opt)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewHardenedStream(b, binding, false, opt)
	if err != nil {
		t.Fatal(err)
	}

	msg := bytes.Repeat([]byte("abcdefgh"), 2000) // 16 KiB
	go func() {
		if _, err := cli.Write(msg); err != nil {
			t.Errorf("write: %v", err)
		}
	}()

	got := make([]byte, len(msg))
	if _, err := io.ReadFull(srv, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("payload mismatch over hardened stream")
	}
}

func TestHardenedStreamLargeWriteSplits(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	binding := []byte("test-binding-material-0987654321")
	opt := DefaultHardenedOptions()
	opt.RateBytesPerSec = 0
	opt.PadMax = 0

	cli, err := NewHardenedStream(a, binding, true, opt)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewHardenedStream(b, binding, false, opt)
	if err != nil {
		t.Fatal(err)
	}

	// Three chunks plus a partial: one Write must become several frames.
	msg := bytes.Repeat([]byte("z"), MaxPlainChunk*3+123)
	go func() {
		if _, err := cli.Write(msg); err != nil {
			t.Errorf("write: %v", err)
		}
	}()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(srv, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("payload mismatch across split frames")
	}
}

func TestHardenedStreamWrongBindingFails(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	opt := DefaultHardenedOptions()
	cli, err := NewHardenedStream(a, []byte("binding-one-000000000000000000"), true, opt)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewHardenedStream(b, []byte("binding-two-111111111111111111"), false, opt)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = a.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = cli.Write([]byte("secret"))
	}()
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := srv.Read(make([]byte, 64)); err == nil {
		t.Fatal("read across mismatched bindings succeeded")
	}
}

// bufferRW is an in-memory ReadWriteCloser for exhaustion tests: writes
// never block waiting for a reader.
type bufferRW struct{ bytes.Buffer }

func (b *bufferRW) Close() error { return nil }

// S7: the max sequence is never sealed, and exhaustion latches the stream
// dead so retries fail identically instead of sealing the sentinel/wrap.
func TestHardenedSeqExhaustionRefusesBeforeSealing(t *testing.T) {
	binding := []byte("test-binding-material-seq-exhaust")
	opt := DefaultHardenedOptions()
	opt.RateBytesPerSec = 0
	opt.PadMax = 0

	rw := &bufferRW{}
	cli, err := NewHardenedStream(rw, binding, true, opt)
	if err != nil {
		t.Fatal(err)
	}
	cli.seq = ^uint32(0) // exhausted
	if _, err := cli.Write([]byte("x")); !errors.Is(err, ErrSeqExhausted) {
		t.Fatalf("write at max seq: err=%v, want ErrSeqExhausted", err)
	}
	if rw.Len() != 0 {
		t.Fatalf("max-seq frame was sealed/written (%d bytes)", rw.Len())
	}
	if _, err := cli.Write([]byte("x")); !errors.Is(err, ErrSeqExhausted) {
		t.Fatalf("retry after exhaustion: err=%v, want latched ErrSeqExhausted", err)
	}
	if rw.Len() != 0 {
		t.Fatalf("retry sealed a frame (%d bytes)", rw.Len())
	}

	// The last usable sequence still seals; the NEXT write refuses.
	rw2 := &bufferRW{}
	cli2, err := NewHardenedStream(rw2, binding, true, opt)
	if err != nil {
		t.Fatal(err)
	}
	cli2.seq = ^uint32(0) - 1
	if _, err := cli2.Write([]byte("ok")); err != nil {
		t.Fatalf("write at max-1 seq: %v", err)
	}
	if rw2.Len() == 0 {
		t.Fatal("max-1 frame not written")
	}
	before := rw2.Len()
	if _, err := cli2.Write([]byte("x")); !errors.Is(err, ErrSeqExhausted) {
		t.Fatalf("write past max-1: err=%v, want ErrSeqExhausted", err)
	}
	if rw2.Len() != before {
		t.Fatalf("exhausted write sealed %d new bytes", rw2.Len()-before)
	}

	// Packet level: Seal itself refuses the sentinel.
	pkt, err := NewPacket(make([]byte, 32), CodecChaChaPoly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pkt.Seal(^uint32(0), 0, []byte("x"), nil); !errors.Is(err, ErrSeqExhausted) {
		t.Fatalf("Packet.Seal(max): err=%v, want ErrSeqExhausted", err)
	}
}

func TestPacerThrottlesWithoutBlocking(t *testing.T) {
	p := newPacer(1<<20, 1024) // 1 MiB/s, 1 KiB burst
	start := time.Now()
	if err := p.wait(1024); err != nil {
		t.Fatal(err)
	}
	// Consuming one more burst must wait roughly one burst/rate (1 ms).
	if err := p.wait(1024); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("pacer slept %v, expected ~1ms", d)
	}
}
