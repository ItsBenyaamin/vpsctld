// Hardened AEAD datagrams (hf1): a self-framed packet layer whose frames carry
// an explicit length, an authenticated header (codec, sequence, sender offset,
// pad length), a 96-bit explicit nonce, and AEAD-sealed plaintext with an
// authenticated pad. It exists so bulk carriage can vary its frame shape and
// never present one fixed-length ciphertext pattern to a middlebox.
package noiseconn

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// PacketCodec selects the AEAD used for one datagram direction. Both choices
// use a 96-bit explicit nonce and a 16-byte tag, so rotating the codec never
// changes the envelope.
type PacketCodec uint8

const (
	// CodecChaChaPoly is the default: ChaCha20-Poly1305.
	CodecChaChaPoly PacketCodec = iota
	// CodecAESGCM is the alternate: AES-256-GCM (needs the aesgcm build tag).
	CodecAESGCM
)

// ErrCodecUnsupported reports a codec this binary cannot open.
var ErrCodecUnsupported = errors.New("noiseconn: unsupported packet codec")

// ErrSeqExhausted reports a sequence space that is spent. The maximum
// sequence value is never sealed: sealing it (and then wrapping to 0)
// would reuse a (key, nonce) pair, so callers must refuse before sealing
// and latch the stream dead.
var ErrSeqExhausted = errors.New("noiseconn: hardened sequence exhausted")

const (
	// nonceSize is the shared AEAD nonce size (96 bits).
	nonceSize = chacha20poly1305.NonceSize

	// pktPrefixLen is the total-frame length prefix.
	pktPrefixLen = 4
	// pktHdrLen is codec(1) + seq(4) + recvOff(8) + padLen(1) after the prefix.
	pktHdrLen = 1 + 4 + 8 + 1
	// pktADLen is everything the AEAD authenticates as additional data:
	// prefix + header. Frame sizes and ordering are therefore tamper-evident.
	pktADLen = pktPrefixLen + pktHdrLen
	// pktTagLen is the AEAD authentication tag.
	pktTagLen = 16
	// pktOverhead is the fixed envelope cost of one frame.
	pktOverhead = pktADLen + nonceSize + pktTagLen
	// maxPacketFrame bounds one frame accepted from the wire.
	maxPacketFrame = 1 << 20

	// MaxPlainChunk is the largest plaintext sealed into one hardened frame.
	MaxPlainChunk = 16 << 10
)

// String renders a codec for logs.
func (c PacketCodec) String() string {
	switch c {
	case CodecChaChaPoly:
		return "ChaChaPoly"
	case CodecAESGCM:
		return "AESGCM"
	default:
		return fmt.Sprintf("unknown(%d)", int(c))
	}
}

// Packet seals and opens one direction of one hardened session. seq increases
// by one per sealed frame; recvOff is the sender's cumulative plaintext offset.
type Packet struct {
	codec PacketCodec
	ae    cipher.AEAD
	nonce []byte
}

// NewPacket builds a packet sealer for a 32-byte key and codec.
func NewPacket(key []byte, codec PacketCodec) (*Packet, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("noiseconn: packet key must be 32 bytes, got %d", len(key))
	}
	var (
		ae  cipher.AEAD
		err error
	)
	switch codec {
	case CodecChaChaPoly:
		ae, err = chacha20poly1305.New(key)
	case CodecAESGCM:
		ae, err = newAESGCMSealer(key)
	default:
		return nil, fmt.Errorf("%w: %d", ErrCodecUnsupported, codec)
	}
	if err != nil {
		return nil, fmt.Errorf("noiseconn: %s: %w", codec, err)
	}
	return &Packet{codec: codec, ae: ae, nonce: make([]byte, nonceSize)}, nil
}

// newAESGCMSealer builds AES-256-GCM. The AES primitive is registered by the
// aesgcm build-tagged file so a default build never links it.
func newAESGCMSealer(key []byte) (cipher.AEAD, error) {
	block, err := aesNewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Codec reports the sealer's codec.
func (p *Packet) Codec() PacketCodec { return p.codec }

// packetNonce derives the 12-byte nonce for seq. It is a hash of a fixed salt,
// the codec and the sequence, so it never repeats for a repeated (key, seq)
// pair and never leaks the plaintext offset ordering beyond the visible header.
func (p *Packet) packetNonce(seq uint32) []byte {
	var b [8 + 1 + 4]byte
	copy(b[:8], []byte{0x68, 0x66, 0x31, 0x2F, 0x76, 0x70, 0x73, 0x63})
	b[8] = byte(p.codec)
	binary.BigEndian.PutUint32(b[9:], seq)
	sum := sha256.Sum256(b[:])
	copy(p.nonce, sum[:nonceSize])
	return p.nonce
}

// Seal frames plaintext with pad into one complete datagram (length prefix
// included). The pad is authenticated: it is part of the AEAD payload and is
// stripped by Open, so a tampered pad fails authentication.
func (p *Packet) Seal(seq uint32, recvOff uint64, plaintext, pad []byte) ([]byte, error) {
	if seq == ^uint32(0) {
		// Refuse BEFORE sealing: the max value is the exhaustion sentinel,
		// never a usable nonce. Sealing it and letting a caller wrap to 0
		// would reuse a (key, nonce) pair.
		return nil, ErrSeqExhausted
	}
	total := pktOverhead + len(plaintext) + len(pad)
	if total > maxPacketFrame {
		return nil, fmt.Errorf("noiseconn: hardened frame too large (%d)", total)
	}
	frame := make([]byte, total)
	binary.BigEndian.PutUint32(frame[0:4], uint32(total))
	frame[4] = byte(p.codec)
	binary.BigEndian.PutUint32(frame[5:9], seq)
	binary.BigEndian.PutUint64(frame[9:17], recvOff)
	frame[17] = byte(len(pad))
	nonce := p.packetNonce(seq)
	copy(frame[pktADLen:pktADLen+nonceSize], nonce)
	payload := plaintext
	if len(pad) > 0 {
		payload = make([]byte, 0, len(plaintext)+len(pad))
		payload = append(payload, plaintext...)
		payload = append(payload, pad...)
	}
	ct := p.ae.Seal(nil, nonce, payload, frame[:pktADLen])
	copy(frame[pktADLen+nonceSize:], ct)
	return frame, nil
}

// Open validates and decrypts one complete datagram, returning the plaintext
// (pad stripped) plus the sender's sequence and offset.
func (p *Packet) Open(frame []byte) (plaintext []byte, seq uint32, recvOff uint64, err error) {
	if len(frame) < pktOverhead {
		return nil, 0, 0, fmt.Errorf("noiseconn: hardened frame too short (%d)", len(frame))
	}
	if got := int(binary.BigEndian.Uint32(frame[0:4])); got != len(frame) {
		return nil, 0, 0, fmt.Errorf("noiseconn: hardened frame length %d != %d", got, len(frame))
	}
	if PacketCodec(frame[4]) != p.codec {
		return nil, 0, 0, fmt.Errorf("noiseconn: packet codec %d != expected %d", frame[4], p.codec)
	}
	seq = binary.BigEndian.Uint32(frame[5:9])
	recvOff = binary.BigEndian.Uint64(frame[9:17])
	padLen := int(frame[17])
	nonce := frame[pktADLen : pktADLen+nonceSize]
	pt, err := p.ae.Open(nil, nonce, frame[pktADLen+nonceSize:], frame[:pktADLen])
	if err != nil {
		return nil, 0, 0, fmt.Errorf("noiseconn: packet auth failed: %w", err)
	}
	if padLen > len(pt) {
		return nil, 0, 0, fmt.Errorf("noiseconn: pad length %d exceeds plaintext %d", padLen, len(pt))
	}
	return pt[:len(pt)-padLen], seq, recvOff, nil
}

// aesGCMCipherFunc is installed by the aesgcm build-tagged file.
var aesGCMCipherFunc func(key []byte) (cipher.Block, error)

// setAESGCMCipher installs the AES primitive without an import cycle.
// Its only caller is packet_aesgcm.go, which carries //go:build aesgcm
// (see the build-aesgcm Makefile target); in a default build this setter
// is never called and newAESGCMSealer reports the codec unavailable.
func setAESGCMCipher(f func(key []byte) (cipher.Block, error)) { aesGCMCipherFunc = f }

func aesNewCipher(key []byte) (cipher.Block, error) {
	if aesGCMCipherFunc == nil {
		return nil, errors.New("noiseconn: aes-256-gcm unavailable — build with -tags aesgcm")
	}
	return aesGCMCipherFunc(key)
}
