package noiseconn

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"
)

// Reliable encrypted datagrams (plan T14): one UDPSession is a byte-stream
// endpoint over UDP — explicit-nonce PacketAEAD (order-independent), 32-packet
// send window, cumulative acks, retransmission of the identical datagram
// (receiver dedups), and an idle ping. ponytail: window=32 + cumulative ack
// keeps a PTY usable; no congestion control — if udp becomes primary,
// replace with quic-go.

const (
	// udpWindow is the max unacked data/ping packets in flight.
	udpWindow = 32
	// udpOutOfOrder is how far ahead of the contiguous stream a packet may
	// arrive before being dropped (spec §5.8 receive rules).
	udpOutOfOrder = 64
	// udpMaxPayload is the plaintext bytes per datagram — inner
	// [flags][ackSeq][payload] + 16-byte tag + 4-byte seq stays well under
	// any real MTU. ponytail: fixed size, no path-MTU discovery.
	udpMaxPayload = 1000
	// flagAck marks a pure-ack datagram: its own seq is outside the data
	// stream (nonce space 0x8000_0000+) and must not be acked back.
	flagAck = 0x01
	// ackSeqBias separates ack datagram seqs from data seqs so the
	// explicit nonce never repeats under the same key.
	ackSeqBias = 0x8000_0000

	defaultRetransmit = 300 * time.Millisecond
	defaultPing       = 30 * time.Second
	defaultMaxTries   = 5
)

// ErrConnLost is returned once retransmission gives up (spec §5.8: max 5
// retries → "connection lost").
var ErrConnLost = errors.New("connection lost")

// UDPSession is one reliable encrypted byte stream. The caller owns the
// socket: sendTo writes one datagram, HandleDatagram feeds received ones in.
type UDPSession struct {
	sendTo func([]byte) error
	aead   *PacketAEAD

	mu     sync.Mutex
	rdCond *sync.Cond
	wrCond *sync.Cond

	seq      uint32 // next data/ping seq (< ackSeqBias)
	sendBase uint32 // oldest unacked data seq
	inflight map[uint32]*udpInflight

	highWater uint32 // highest contiguous data seq received
	jitter    map[uint32][]byte
	rq        [][]byte // ordered plaintext ready for Read
	rbuf      []byte
	err       error

	ackCounter uint32
	lastSend   time.Time

	retransmitEvery time.Duration
	pingEvery       time.Duration
	maxTries        int

	stop chan struct{}
	done chan struct{}
	once sync.Once
}

type udpInflight struct {
	data  []byte
	tries int
	last  time.Time
}

// NewUDPSession starts the reliability engine for key (32 bytes, from the
// IK handshake). sendTo must be safe to call from multiple goroutines.
func NewUDPSession(key []byte, sendTo func([]byte) error) (*UDPSession, error) {
	aead, err := NewPacketAEAD(key)
	if err != nil {
		return nil, err
	}
	s := &UDPSession{
		sendTo:          sendTo,
		aead:            aead,
		inflight:        make(map[uint32]*udpInflight),
		highWater:       ^uint32(0), // next expected = 0
		jitter:          make(map[uint32][]byte),
		retransmitEvery: defaultRetransmit,
		pingEvery:       defaultPing,
		maxTries:        defaultMaxTries,
		stop:            make(chan struct{}),
		done:            make(chan struct{}),
		lastSend:        time.Now(),
	}
	s.rdCond = sync.NewCond(&s.mu)
	s.wrCond = sync.NewCond(&s.mu)
	go s.ticker()
	return s, nil
}

// HandleDatagram processes one received datagram: ack bookkeeping, replay
// rejection, in-order delivery, and the counter-ack (never for pure acks).
func (s *UDPSession) HandleDatagram(d []byte) error {
	if len(d) < 4+1+4+16 {
		return errors.New("noiseconn: short udp datagram")
	}
	seq := binary.BigEndian.Uint32(d[:4])
	inner, err := s.aead.Open(uint64(seq), d[4:])
	if err != nil {
		return err // forged/corrupt: silent drop, no ack (unauthenticated)
	}
	if len(inner) < 5 {
		return errors.New("noiseconn: short udp inner frame")
	}
	flags := inner[0]
	ackSeq := binary.BigEndian.Uint32(inner[1:5])
	payload := inner[5:]

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}

	// 1. cumulative ack → free the send window
	if int32(ackSeq-(s.sendBase-1)) > 0 {
		newBase := ackSeq + 1
		for k := range s.inflight {
			if int32(k-newBase) < 0 {
				delete(s.inflight, k)
			}
		}
		s.sendBase = newBase
		s.wrCond.Broadcast()
	}

	// 2. pure acks stop here — their own seq lives outside the data stream
	if flags&flagAck != 0 {
		return nil
	}

	// 3. data/ping seq: replay → re-ack, never re-deliver; too far ahead →
	// drop; otherwise buffer and advance contiguous delivery.
	ahead := int32(seq - (s.highWater + 1))
	switch {
	case ahead > udpOutOfOrder:
		return nil // drop, no ack (spec §5.8)
	case ahead < 0:
		s.sendAckLocked() // duplicate: the ack may have been lost
	default:
		if _, ok := s.jitter[seq]; !ok {
			s.jitter[seq] = payload
		}
		for {
			next := s.highWater + 1
			p, ok := s.jitter[next]
			if !ok {
				break
			}
			delete(s.jitter, next)
			s.highWater = next
			if len(p) > 0 {
				s.rq = append(s.rq, p)
			}
		}
		s.rdCond.Broadcast()
		s.sendAckLocked()
	}
	return nil
}

// Write chunks p into datagrams and sends them, blocking while the window
// is full. Returns the terminal session error once one is set.
func (s *UDPSession) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > udpMaxPayload {
			chunk = chunk[:udpMaxPayload]
		}
		d, err := s.packData(chunk)
		if err != nil {
			return total, err
		}
		_ = s.sendTo(d)
		p = p[len(chunk):]
		total += len(chunk)
	}
	return total, nil
}

// packData reserves a window slot and builds the sealed datagram.
func (s *UDPSession) packData(payload []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.inflight) >= udpWindow && s.err == nil {
		s.wrCond.Wait()
	}
	if s.err != nil {
		return nil, s.err
	}
	if s.seq >= ackSeqBias {
		return nil, ErrConnLost // 2^31 packets: session is over anyway
	}
	seq := s.seq
	s.seq++
	d := s.packLocked(seq, 0, payload)
	s.inflight[seq] = &udpInflight{data: d, tries: 1, last: time.Now()}
	s.lastSend = time.Now()
	return d, nil
}

// packLocked seals [flags][ackSeq][payload] under seq (caller holds mu).
func (s *UDPSession) packLocked(seq, flags uint32, payload []byte) []byte {
	inner := make([]byte, 5+len(payload))
	inner[0] = byte(flags)
	binary.BigEndian.PutUint32(inner[1:5], s.highWater)
	copy(inner[5:], payload)
	ct := s.aead.Seal(uint64(seq), inner)
	out := make([]byte, 4+len(ct))
	binary.BigEndian.PutUint32(out[:4], seq)
	copy(out[4:], ct)
	return out
}

// sendAckLocked emits one fire-and-forget cumulative ack: its own seq is in
// the ack nonce space (never acked back — no ack loops).
func (s *UDPSession) sendAckLocked() {
	s.ackCounter++
	seq := ackSeqBias | (s.ackCounter &^ ackSeqBias)
	d := s.packLocked(seq, flagAck, nil)
	_ = s.sendTo(d)
}

// Read returns ordered plaintext; blocks until data or a terminal error.
func (s *UDPSession) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.rbuf) == 0 {
		for len(s.rq) == 0 && s.err == nil {
			s.rdCond.Wait()
		}
		if len(s.rq) == 0 {
			return 0, s.err // terminal
		}
		s.rbuf = s.rq[0]
		s.rq = s.rq[1:]
	}
	n := copy(p, s.rbuf)
	s.rbuf = s.rbuf[n:]
	return n, nil
}

// Close terminates the session (readers/writers see io.ErrClosedPipe).
func (s *UDPSession) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.failLocked(io.ErrClosedPipe)
		s.mu.Unlock()
		close(s.stop)
	})
	return nil
}

func (s *UDPSession) failLocked(err error) {
	if s.err == nil {
		s.err = err
	}
	s.rdCond.Broadcast()
	s.wrCond.Broadcast()
}

// ticker drives retransmission and idle pings.
func (s *UDPSession) ticker() {
	defer close(s.done)
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case now := <-t.C:
			s.tick(now)
		}
	}
}

func (s *UDPSession) tick(now time.Time) {
	var resend [][]byte
	var terminal error
	s.mu.Lock()
	if s.err == nil {
		for _, pk := range s.inflight {
			if now.Sub(pk.last) < s.retransmitEvery {
				continue
			}
			pk.tries++
			if pk.tries > s.maxTries {
				terminal = ErrConnLost
				break
			}
			pk.last = now
			resend = append(resend, pk.data) // identical bytes: dedup works
		}
		if terminal == nil && !s.lastSend.IsZero() && now.Sub(s.lastSend) >= s.pingEvery {
			if s.seq < ackSeqBias {
				seq := s.seq
				s.seq++
				d := s.packLocked(seq, 0, nil) // empty ping: advances streams
				s.inflight[seq] = &udpInflight{data: d, tries: 1, last: now}
				s.lastSend = now
				resend = append(resend, d)
			}
		}
		if terminal != nil {
			s.failLocked(terminal)
		}
	}
	s.mu.Unlock()
	for _, d := range resend {
		_ = s.sendTo(d)
	}
}
