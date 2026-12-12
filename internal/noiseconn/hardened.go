package noiseconn

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"sync"
	"time"
)

// Hardened framing labels. Both peers mix these into the channel binding, so a
// hardened frame can never be replayed onto a legacy stream (different keys)
// and the two directions never share a key or a nonce space.
const (
	hardenedInfoC2S = "vpsctl-hf1-c2s"
	hardenedInfoS2C = "vpsctl-hf1-s2c"
)

// DeriveHardenedKeys splits a channel binding into the two directional packet
// keys. binding must be a value both peers compute independently (the Noise
// handshake hash, or a TLS exporter).
func DeriveHardenedKeys(binding []byte) (c2s, s2c []byte, err error) {
	if len(binding) == 0 {
		return nil, nil, errors.New("noiseconn: empty channel binding")
	}
	c2s, err = hkdf.Key(sha256.New, binding, nil, hardenedInfoC2S, 32)
	if err != nil {
		return nil, nil, err
	}
	s2c, err = hkdf.Key(sha256.New, binding, nil, hardenedInfoS2C, 32)
	if err != nil {
		return nil, nil, err
	}
	return c2s, s2c, nil
}

// HardenedOptions tunes one hardened stream.
type HardenedOptions struct {
	// Codec selects the AEAD (both ends must agree).
	Codec PacketCodec
	// PadMax is the largest random pad appended to a frame, in bytes. 0
	// disables padding. Padding varies each frame, so a capture cannot learn
	// the plaintext length from the frame length.
	PadMax int
	// RateBytesPerSec caps the send rate; 0 disables pacing. The pacer exists
	// so a bulk write is delivered as a paced sequence of bounded frames
	// instead of one burst that fills the congestion window and then stalls.
	RateBytesPerSec int
	// Burst is the pacer's initial allowance in bytes (default 4x a chunk).
	Burst int
}

// DefaultHardenedOptions is the policy the app uses when hardened framing is
// negotiated: ChaCha20-Poly1305, padding up to 32 bytes per frame, and a rate
// cap far above any path this tool has measured (so it never binds in normal
// use, but a single Write can never dump an unbounded burst).
func DefaultHardenedOptions() HardenedOptions {
	return HardenedOptions{
		Codec:           CodecChaChaPoly,
		PadMax:          32,
		RateBytesPerSec: 8 << 20,
		Burst:           4 * MaxPlainChunk,
	}
}

// HardenedStream is an io.ReadWriteCloser that seals each Write into one or
// more hardened datagrams and returns each Read as the plaintext of one
// datagram. It is safe for one concurrent reader and one concurrent writer.
type HardenedStream struct {
	rw  io.ReadWriteCloser
	snd *Packet
	rcv *Packet

	wmu    sync.Mutex
	seq    uint32
	dead   error // latched send failure (e.g. sequence exhaustion): every later Write fails with it
	off    uint64
	pacer  *pacer
	padMax int
	pad    *mrand.Rand
	padMu  sync.Mutex

	rmu     sync.Mutex
	wantSeq uint32
	buf     []byte

	binding []byte
}

// NewHardenedStream wraps rw with hardened framing. initiator identifies the
// client half (which key seals and which opens).
func NewHardenedStream(rw io.ReadWriteCloser, binding []byte, initiator bool, opt HardenedOptions) (*HardenedStream, error) {
	c2s, s2c, err := DeriveHardenedKeys(binding)
	if err != nil {
		return nil, err
	}
	sendKey, recvKey := c2s, s2c
	if !initiator {
		sendKey, recvKey = s2c, c2s
	}
	snd, err := NewPacket(sendKey, opt.Codec)
	if err != nil {
		return nil, err
	}
	rcv, err := NewPacket(recvKey, opt.Codec)
	if err != nil {
		return nil, err
	}
	var seedb [8]byte
	if _, err := rand.Read(seedb[:]); err != nil {
		return nil, err
	}
	s := &HardenedStream{
		rw:      rw,
		snd:     snd,
		rcv:     rcv,
		binding: append([]byte(nil), binding...),
		pad:     mrand.New(mrand.NewSource(int64(binary.BigEndian.Uint64(seedb[:])))),
	}
	if opt.PadMax > 0 {
		s.padMax = opt.PadMax
	}
	if opt.RateBytesPerSec > 0 {
		burst := opt.Burst
		if burst <= 0 {
			burst = 4 * MaxPlainChunk
		}
		s.pacer = newPacer(float64(opt.RateBytesPerSec), burst)
	}
	return s, nil
}

// ChannelBinding returns the binding this stream was keyed from, so a wrapper
// higher up can re-derive the same keys if it needs to.
func (s *HardenedStream) ChannelBinding() []byte { return s.binding }

// Read returns plaintext from the next datagram. A partial read leaves the
// remainder buffered for the following call.
func (s *HardenedStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for len(s.buf) == 0 {
		var hdr [pktPrefixLen]byte
		if _, err := io.ReadFull(s.rw, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint32(hdr[:]))
		if n < pktOverhead || n > maxPacketFrame {
			return 0, fmt.Errorf("noiseconn: hardened frame length %d out of range", n)
		}
		frame := make([]byte, n)
		copy(frame, hdr[:])
		if _, err := io.ReadFull(s.rw, frame[pktPrefixLen:]); err != nil {
			return 0, err
		}
		pt, seq, _, err := s.rcv.Open(frame)
		if err != nil {
			return 0, err
		}
		if seq != s.wantSeq {
			return 0, fmt.Errorf("noiseconn: hardened sequence %d, want %d", seq, s.wantSeq)
		}
		s.wantSeq++
		s.buf = pt
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// Write seals p as one or more hardened datagrams. Oversized writes are split
// at MaxPlainChunk, which also bounds each frame's wire size.
func (s *HardenedStream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if len(p) == 0 {
		if err := s.writeFrame(nil); err != nil {
			return 0, err
		}
		return 0, nil
	}
	written := 0
	for written < len(p) {
		end := written + MaxPlainChunk
		if end > len(p) {
			end = len(p)
		}
		if err := s.writeFrame(p[written:end]); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

// writeFrame seals and writes one datagram. Caller holds wmu.
func (s *HardenedStream) writeFrame(chunk []byte) error {
	if s.dead != nil {
		return s.dead
	}
	if s.seq == ^uint32(0) {
		// Sequence space is exhausted — refuse BEFORE sealing and latch
		// the stream dead: a reused (key, seq) pair would reuse a nonce,
		// and a retry must fail the same way instead of sealing the
		// sentinel (or wrapping to 0) on a second attempt.
		s.dead = ErrSeqExhausted
		return s.dead
	}
	pad := s.padBytes()
	frame, err := s.snd.Seal(s.seq, s.off, chunk, pad)
	if err != nil {
		if errors.Is(err, ErrSeqExhausted) {
			s.dead = err
		}
		return err
	}
	if s.pacer != nil {
		if err := s.pacer.wait(len(frame)); err != nil {
			return err
		}
	}
	if err := writeAll(s.rw, frame); err != nil {
		return err
	}
	s.seq++
	s.off += uint64(len(chunk))
	return nil
}

// padBytes returns this frame's random pad (length varies per frame).
func (s *HardenedStream) padBytes() []byte {
	if s.padMax <= 0 {
		return nil
	}
	s.padMu.Lock()
	n := s.pad.Intn(s.padMax + 1)
	s.padMu.Unlock()
	if n == 0 {
		return nil
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil
	}
	return b
}

// Close closes the underlying transport.
func (s *HardenedStream) Close() error { return s.rw.Close() }

// SetReadDeadline forwards to the transport when it supports deadlines.
func (s *HardenedStream) SetReadDeadline(t time.Time) error {
	if c, ok := s.rw.(interface{ SetReadDeadline(time.Time) error }); ok {
		return c.SetReadDeadline(t)
	}
	return nil
}

// SetWriteDeadline forwards to the transport when it supports deadlines.
func (s *HardenedStream) SetWriteDeadline(t time.Time) error {
	if c, ok := s.rw.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return c.SetWriteDeadline(t)
	}
	return nil
}

// pacer is a token bucket: wait blocks until n bytes of allowance are
// available, so a large transfer is emitted as a steady sequence instead of a
// single burst that a stateful middlebox can classify and clamp.
type pacer struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newPacer(rate float64, burst int) *pacer {
	return &pacer{rate: rate, burst: float64(burst), tokens: float64(burst), last: time.Now()}
}

// wait consumes n tokens, sleeping while the bucket is empty.
func (p *pacer) wait(n int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	need := float64(n)
	for {
		now := time.Now()
		p.tokens += now.Sub(p.last).Seconds() * p.rate
		if p.tokens > p.burst {
			p.tokens = p.burst
		}
		p.last = now
		if p.tokens >= need {
			p.tokens -= need
			return nil
		}
		deficit := need - p.tokens
		time.Sleep(time.Duration(deficit / p.rate * float64(time.Second)))
	}
}

// writeAll writes b completely.
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
