package noiseconn

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// PacketAEAD seals individual UDP datagrams with explicit sequence-number
// nonces (WireGuard-style, spec §5.8): nonce = 4 zero bytes ‖ u64 BE(seq).
// Unlike Noise's implicit counter this is order-independent, so reordered
// datagrams decrypt correctly and any tamper fails authentication. Duplicate
// sequence numbers decrypt to the same plaintext by construction — rejecting
// replays is the high-water window's job (plan Task 14).
type PacketAEAD struct {
	aead cipher.AEAD
}

// NewPacketAEAD prepares a sealer for a 32-byte transport key.
func NewPacketAEAD(key []byte) (*PacketAEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("noiseconn: transport key must be 32 bytes, got %d", len(key))
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return &PacketAEAD{aead: aead}, nil
}

// seqNonce = 4 zero bytes ‖ uint64 big-endian(seq) — 96-bit explicit nonce.
func seqNonce(seq uint64) [chacha20poly1305.NonceSize]byte {
	var n [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

// Seal encrypts plaintext under the explicit nonce for seq. Wire datagram:
// [4B seq (= nonce)][ciphertext] (spec §5.8).
func (p *PacketAEAD) Seal(seq uint64, plaintext []byte) []byte {
	n := seqNonce(seq)
	return p.aead.Seal(nil, n[:], plaintext, nil)
}

// Open decrypts the ciphertext recorded for seq. Order-independent; any
// tampering or wrong sequence fails authentication.
func (p *PacketAEAD) Open(seq uint64, ct []byte) ([]byte, error) {
	if len(ct) < p.aead.Overhead() {
		return nil, errors.New("noiseconn: datagram shorter than authentication tag")
	}
	n := seqNonce(seq)
	pt, err := p.aead.Open(nil, n[:], ct, nil)
	if err != nil {
		return nil, fmt.Errorf("noiseconn: datagram authentication failed: %w", err)
	}
	return pt, nil
}
