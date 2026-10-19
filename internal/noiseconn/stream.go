// Package noiseconn wraps the Noise IK handshake (spec §4.6/§5.8) in two
// shapes: a length-prefixed Stream over any byte stream (tcp/ws/grpc/http
// bodies) and one-shot datagram handshakes for UDP. Two distinct static
// keypairs — client and server — are never shared; the server extracts the
// client's static from msg1 so listeners can check the allowlist.
package noiseconn

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/flynn/noise"
)

const (
	// SuiteName is the exact Noise protocol name the config below produces
	// (IK, Curve25519, ChaCha20-Poly1305, BLAKE2s) — used verbatim in every
	// handshake (spec §4.6). Asserted against the derived name in tests.
	SuiteName = "Noise_IK_25519_ChaChaPoly_BLAKE2s"
	// Prologue is mixed into every handshake hash; both peers must agree
	// (spec §4.6).
	Prologue = "vpsctl-v1"

	// udpKeyInfo labels the HKDF expansion of the handshake hash into the
	// UDP transport key (spec §5.8).
	udpKeyInfo = "vpsctl-udp-v1"

	// maxDatagram bounds one-shot handshake messages (anti-amplification,
	// spec §5.8: msg1/msg2 carry no application payload). flynn/noise v1.1.0
	// has no MessageSizeLimit, so every handshake frame enforces this cap.
	maxDatagram = 1100

	// maxChunk is the largest plaintext sealed into one stream frame; wire
	// frame = [2B BE len][noise message].
	maxChunk = 16 << 10
	// tagLen is the ChaCha20-Poly1305 authentication tag size.
	tagLen = 16
	// maxStreamFrame is the largest ciphertext accepted in one stream frame.
	maxStreamFrame = maxChunk + tagLen

	// IKMsg1Len is the exact wire length of an IK msg1 for this suite as
	// flynn/noise v1.1.0 emits it: 32-byte ephemeral pub + 64-byte encrypted
	// static block (flynn/noise pads the feed to a 32+32 message body) +
	// 16-byte ChaCha20-Poly1305 tag = 96. The UDP re-answer gate keys on it
	// (H3): garbage of any other length is never mistaken for a re-sent
	// handshake. Pinned by TestIKMsg1Len — never adjust without auditing the
	// gate.
	IKMsg1Len = 96
)

// errHandshake wraps handshake-completion failures with the prefix asserted
// by tests (plan Task 8). Transport I/O errors pass through unwrapped so
// failover logic can classify them.
func errHandshake(err error) error { return fmt.Errorf("handshake failed: %w", err) }

// newConfig builds the shared IK config: same suite, pattern and prologue on
// both sides; only initiator flag, own static and pinned peer static differ.
func newConfig(initiator bool, static noise.DHKey, peerStatic []byte) noise.Config {
	return noise.Config{
		CipherSuite:   noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s),
		Pattern:       noise.HandshakeIK,
		Initiator:     initiator,
		Prologue:      []byte(Prologue),
		StaticKeypair: static,
		PeerStatic:    peerStatic,
	}
}

// Stream is an encrypted io.ReadWriteCloser over one or two byte streams.
// Plaintext is chunked into ≤16 KiB frames with an implicit Noise cipher
// counter. Safe for one concurrent reader and one concurrent writer.
type Stream struct {
	r      io.Reader
	w      io.Writer
	closer io.Closer
	send   *noise.CipherState // nil after Close
	recv   *noise.CipherState
	rmu    sync.Mutex
	wmu    sync.Mutex
	closed atomic.Bool
	rbuf   []byte // decrypted bytes not yet consumed by Read
}

// ClientStream runs the IK initiator handshake over rw and returns the
// encrypted stream plus the handshake hash (channel binding). A wrong pinned
// server public key fails the handshake — no application data is ever sent.
// Close() closes rw when it is an io.Closer.
func ClientStream(rw io.ReadWriter, clientStatic *noise.DHKey, serverStaticPub [32]byte) (*Stream, []byte, error) {
	closer, _ := rw.(io.Closer)
	return clientStream(rw, rw, clientStatic, serverStaticPub, closer)
}

// ClientStreamSplit is ClientStream over split reader/writer — the HTTP
// request/response body split (plan Task 13).
func ClientStreamSplit(r io.Reader, w io.Writer, clientStatic *noise.DHKey, serverStaticPub [32]byte) (*Stream, []byte, error) {
	return clientStream(r, w, clientStatic, serverStaticPub, nil)
}

func clientStream(r io.Reader, w io.Writer, clientStatic *noise.DHKey, serverStaticPub [32]byte, closer io.Closer) (*Stream, []byte, error) {
	hs, err := noise.NewHandshakeState(newConfig(true, *clientStatic, serverStaticPub[:]))
	if err != nil {
		return nil, nil, err
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil) // IK msg1, no payload
	if err != nil {
		return nil, nil, errHandshake(err)
	}
	if err := writeHandshakeFrame(w, msg1); err != nil {
		return nil, nil, err
	}
	msg2, err := readHandshakeFrame(r)
	if err != nil {
		return nil, nil, err
	}
	payload, cs1, cs2, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, nil, errHandshake(err)
	}
	if len(payload) != 0 {
		return nil, nil, errHandshake(errors.New("unexpected handshake payload"))
	}
	if cs1 == nil || cs2 == nil {
		return nil, nil, errHandshake(errors.New("handshake incomplete"))
	}
	return &Stream{r: r, w: w, closer: closer, send: cs1, recv: cs2}, hs.ChannelBinding(), nil
}

// ServerStream runs the IK responder handshake over rw. It returns the
// encrypted stream, the client's static public key extracted from msg1
// (for the allowlist check, plan Task 9), and the handshake hash.
// Close() closes rw when it is an io.Closer.
func ServerStream(rw io.ReadWriter, serverStatic *noise.DHKey) (*Stream, [32]byte, []byte, error) {
	closer, _ := rw.(io.Closer)
	return serverStream(rw, rw, serverStatic, closer)
}

// ServerStreamSplit is ServerStream over split reader/writer (plan Task 13).
func ServerStreamSplit(r io.Reader, w io.Writer, serverStatic *noise.DHKey) (*Stream, [32]byte, []byte, error) {
	return serverStream(r, w, serverStatic, nil)
}

func serverStream(r io.Reader, w io.Writer, serverStatic *noise.DHKey, closer io.Closer) (*Stream, [32]byte, []byte, error) {
	var zeroPub [32]byte
	hs, err := noise.NewHandshakeState(newConfig(false, *serverStatic, nil))
	if err != nil {
		return nil, zeroPub, nil, err
	}
	msg1, err := readHandshakeFrame(r)
	if err != nil {
		return nil, zeroPub, nil, errHandshake(err)
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, zeroPub, nil, errHandshake(err) // wrong pinned key, tamper, …
	}
	msg2, cs1, cs2, err := hs.WriteMessage(nil, nil) // IK msg2, no payload
	if err != nil {
		return nil, zeroPub, nil, errHandshake(err)
	}
	if cs1 == nil || cs2 == nil {
		return nil, zeroPub, nil, errHandshake(errors.New("handshake incomplete"))
	}
	clientPub := hs.PeerStatic()
	if len(clientPub) != 32 {
		return nil, zeroPub, nil, errHandshake(errors.New("missing client static"))
	}
	if err := writeHandshakeFrame(w, msg2); err != nil {
		return nil, zeroPub, nil, err
	}
	var pub [32]byte
	copy(pub[:], clientPub)
	// Split(): cs1 encrypts initiator→responder, cs2 responder→initiator.
	return &Stream{r: r, w: w, closer: closer, send: cs2, recv: cs1}, pub, hs.ChannelBinding(), nil
}

// DatagramClient holds the client half of a one-shot IK handshake: the
// ephemeral private needed to consume msg2 is generated while building msg1
// and cannot be recovered from msg2 alone, so it lives here until Finish.
type DatagramClient struct {
	hs *noise.HandshakeState
}

// HandshakeDatagramClient builds msg1 (no application payload — anti-
// amplification, spec §5.8) and returns it with a finisher that consumes the
// server's msg2.
func HandshakeDatagramClient(clientStatic *noise.DHKey, serverStaticPub [32]byte) ([]byte, *DatagramClient, error) {
	hs, err := noise.NewHandshakeState(newConfig(true, *clientStatic, serverStaticPub[:]))
	if err != nil {
		return nil, nil, err
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, nil, errHandshake(err)
	}
	if len(msg1) > maxDatagram {
		return nil, nil, fmt.Errorf("noiseconn: msg1 is %d bytes, exceeds %d", len(msg1), maxDatagram)
	}
	return msg1, &DatagramClient{hs: hs}, nil
}

// HandshakeHash is the final handshake binding (Noise h after msg2) — what
// the client's first-frame HMAC covers (spec §5.8). Call after Finish.
func (d *DatagramClient) HandshakeHash() []byte {
	return d.hs.ChannelBinding()
}

// Finish processes the server's msg2 and returns the UDP transport key:
// HKDF(handshake hash, info "vpsctl-udp-v1") (spec §5.8).
func (d *DatagramClient) Finish(msg2 []byte) ([]byte, error) {
	if len(msg2) == 0 || len(msg2) > maxDatagram {
		return nil, fmt.Errorf("noiseconn: msg2 size %d out of range", len(msg2))
	}
	_, cs1, cs2, err := d.hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, errHandshake(err)
	}
	if cs1 == nil || cs2 == nil {
		return nil, errHandshake(errors.New("handshake incomplete"))
	}
	return udpTransportKey(d.hs.ChannelBinding())
}

// HandshakeDatagramServer consumes msg1 and produces msg2 (no application
// payload), the client's static public key extracted from msg1 (allowlist
// check, plan Task 9), and the shared transport key. msg1 larger than
// maxDatagram is rejected before any parsing (spec §5.8).
func HandshakeDatagramServer(serverStatic *noise.DHKey, msg1 []byte) ([]byte, [32]byte, []byte, []byte, error) {
	var zeroPub [32]byte
	if len(msg1) == 0 || len(msg1) > maxDatagram {
		return nil, zeroPub, nil, nil, errHandshake(fmt.Errorf("msg1 size %d out of range", len(msg1)))
	}
	hs, err := noise.NewHandshakeState(newConfig(false, *serverStatic, nil))
	if err != nil {
		return nil, zeroPub, nil, nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, zeroPub, nil, nil, errHandshake(err)
	}
	msg2, cs1, cs2, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, zeroPub, nil, nil, errHandshake(err)
	}
	if cs1 == nil || cs2 == nil {
		return nil, zeroPub, nil, nil, errHandshake(errors.New("handshake incomplete"))
	}
	if len(msg2) > maxDatagram {
		return nil, zeroPub, nil, nil, fmt.Errorf("noiseconn: msg2 is %d bytes, exceeds %d", len(msg2), maxDatagram)
	}
	hash := hs.ChannelBinding()
	key, err := udpTransportKey(hash) // handshake hash
	if err != nil {
		return nil, zeroPub, nil, nil, err
	}
	clientPub := hs.PeerStatic()
	if len(clientPub) != 32 {
		return nil, zeroPub, nil, nil, errHandshake(errors.New("missing client static"))
	}
	copy(zeroPub[:], clientPub)
	return msg2, zeroPub, key, hash, nil
}

// udpTransportKey = HKDF-SHA256(handshake hash, info "vpsctl-udp-v1").
func udpTransportKey(handshakeHash []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, handshakeHash, nil, udpKeyInfo, 32)
}

// Read returns decrypted plaintext, transparently pulling the next frame as
// needed. A frame that fails authentication is a hard error.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for len(s.rbuf) == 0 {
		if s.recv == nil {
			return 0, io.ErrClosedPipe
		}
		frame, err := s.readFrame()
		if err != nil {
			return 0, err
		}
		s.rbuf = frame
	}
	n := copy(p, s.rbuf)
	s.rbuf = s.rbuf[n:]
	return n, nil
}

// Write seals p into ≤16 KiB length-prefixed frames. A zero-length write
// still sends one empty frame so the peer exercises its empty-payload path.
func (s *Stream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.send == nil {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		if err := s.writeChunk(nil); err != nil {
			return 0, err
		}
		return 0, nil
	}
	written := 0
	for written < len(p) {
		end := written + maxChunk
		if end > len(p) {
			end = len(p)
		}
		if err := s.writeChunk(p[written:end]); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

// Close zeroes (drops) the cipher states and closes the underlying
// connection when we own one. Idempotent. flynn/noise keeps key material in
// unexported fields, so releasing the references is the strongest zeroing
// available at this layer. The transport closes FIRST: a concurrent Read or
// Write may be parked in IO while holding rmu/wmu, and taking those locks
// before unblocking it deadlocks (the detach hang).
func (s *Stream) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	var err error
	if s.closer != nil {
		err = s.closer.Close()
	}
	s.wmu.Lock()
	s.send = nil
	s.wmu.Unlock()
	s.rmu.Lock()
	s.recv = nil
	s.rbuf = nil
	s.rmu.Unlock()
	return err
}

func (s *Stream) writeChunk(chunk []byte) error {
	ct, err := s.send.Encrypt(nil, nil, chunk)
	if err != nil {
		if errors.Is(err, noise.ErrMaxNonce) {
			return io.ErrClosedPipe // nonce exhausted: stream is finished
		}
		return err
	}
	buf := make([]byte, 2+len(ct))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(ct)))
	copy(buf[2:], ct)
	return writeFull(s.w, buf)
}

func (s *Stream) readFrame() ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(s.r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(hdr[:])
	if n < tagLen {
		return nil, errors.New("noiseconn: frame shorter than authentication tag")
	}
	if n > maxStreamFrame {
		return nil, fmt.Errorf("noiseconn: frame of %d bytes exceeds limit", n)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(s.r, ct); err != nil {
		return nil, err
	}
	pt, err := s.recv.Decrypt(nil, nil, ct)
	if err != nil {
		return nil, fmt.Errorf("noiseconn: frame authentication failed: %w", err)
	}
	return pt, nil
}

// writeHandshakeFrame writes [2B BE len][message], bounded by maxDatagram.
func writeHandshakeFrame(w io.Writer, msg []byte) error {
	if len(msg) == 0 || len(msg) > maxDatagram {
		return fmt.Errorf("noiseconn: handshake frame of %d bytes out of range", len(msg))
	}
	buf := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(msg)))
	copy(buf[2:], msg)
	return writeFull(w, buf)
}

func readHandshakeFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(hdr[:])
	if n == 0 || n > maxDatagram {
		return nil, fmt.Errorf("noiseconn: handshake frame of %d bytes out of range", n)
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func writeFull(w io.Writer, b []byte) error {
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
