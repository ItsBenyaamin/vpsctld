package noiseconn

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"
)

func genKey(t *testing.T) noise.DHKey {
	t.Helper()
	kp, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	return kp
}

func pub32(k noise.DHKey) [32]byte {
	var p [32]byte
	copy(p[:], k.Public)
	return p
}

// The declared SuiteName must be exactly what the handshake config derives.
func TestSuiteNameMatchesConfig(t *testing.T) {
	suite := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
	derived := "Noise_" + noise.HandshakeIK.Name + "_" + string(suite.Name())
	if derived != SuiteName {
		t.Fatalf("derived %q, declared %q", derived, SuiteName)
	}
	if Prologue != "vpsctl-v1" {
		t.Fatalf("prologue = %q", Prologue)
	}
}

// net.Pipe echo of 100 random messages (0, 1, 1200, 64 KiB): payloads intact,
// handshake hash identical on both sides, server extracted the client static.
func TestStreamEcho(t *testing.T) {
	ck, sk := genKey(t), genKey(t)
	cli, srv := net.Pipe()

	type serverResult struct {
		stream    *Stream
		clientPub [32]byte
		hash      []byte
		err       error
	}
	resCh := make(chan serverResult, 1)
	serverDone := make(chan struct{})

	go func() {
		defer close(serverDone)
		st, pub, hh, err := ServerStream(srv, &sk)
		if err != nil {
			resCh <- serverResult{err: err}
			_ = srv.Close()
			return
		}
		resCh <- serverResult{stream: st, clientPub: pub, hash: hh}

		// Echo in two goroutines so a multi-frame client write can never
		// deadlock against a blocked echo write on the synchronous pipe.
		frames := make(chan []byte, 64)
		go func() {
			defer close(frames)
			buf := make([]byte, maxChunk)
			for {
				n, rerr := st.Read(buf)
				if n > 0 {
					frames <- append([]byte(nil), buf[:n]...)
				}
				if rerr != nil {
					return
				}
			}
		}()
		writeErr := false
		for f := range frames { // drain to the end even after a write error
			if writeErr {
				continue
			}
			if _, werr := st.Write(f); werr != nil {
				writeErr = true
			}
		}
	}()

	cst, clientHash, err := ClientStream(cli, &ck, pub32(sk))
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	var sr serverResult
	select {
	case sr = <-resCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake timed out")
	}
	if sr.err != nil {
		t.Fatalf("server handshake: %v", sr.err)
	}
	defer func() { _ = cst.Close() }()
	defer func() { _ = sr.stream.Close() }()

	if !bytes.Equal(clientHash, sr.hash) {
		t.Fatalf("handshake hash mismatch:\nclient %x\nserver %x", clientHash, sr.hash)
	}
	if !bytes.Equal(sr.clientPub[:], ck.Public) {
		t.Fatal("server extracted the wrong client static")
	}

	sizes := []int{0, 1, 1200, 64 << 10}
	for i := 0; i < 100; i++ {
		size := sizes[i%len(sizes)]
		msg := make([]byte, size)
		if _, err := rand.Read(msg); err != nil {
			t.Fatal(err)
		}
		if _, err := cst.Write(msg); err != nil {
			t.Fatalf("write %d (%d bytes): %v", i, size, err)
		}
		if size == 0 {
			continue // empty frame: nothing to read back
		}
		echo := make([]byte, size)
		if _, err := io.ReadFull(cst, echo); err != nil {
			t.Fatalf("read echo %d (%d bytes): %v", i, size, err)
		}
		if !bytes.Equal(echo, msg) {
			t.Fatalf("echo %d mismatch", i)
		}
	}

	_ = cst.Close() // releases the pipe → server echo loop exits
	select {
	case <-serverDone:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
}

// A wrong pinned server public key fails the handshake before any
// application data can be sent; the honest server rejects with
// "handshake failed".
func TestWrongPinnedServerPubFails(t *testing.T) {
	ck, sk := genKey(t), genKey(t)
	var wrongPub [32]byte
	copy(wrongPub[:], genKey(t).Public) // some other key — not the server's

	cli, srv := net.Pipe()
	srvErr := make(chan error, 1)
	go func() {
		_, _, _, err := ServerStream(srv, &sk)
		srvErr <- err
		_ = srv.Close()
	}()

	st, hh, err := ClientStream(cli, &ck, wrongPub)
	if err == nil {
		if st != nil {
			_ = st.Close()
		}
		t.Fatal("handshake succeeded against a wrong pinned server pub")
	}
	if st != nil || hh != nil {
		t.Fatalf("failed handshake returned non-nil outputs: %v %x", st, hh)
	}

	select {
	case serr := <-srvErr:
		if serr == nil || !strings.Contains(serr.Error(), "handshake failed") {
			t.Fatalf("server error = %v, want containing %q", serr, "handshake failed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server hung")
	}
}

// Two distinct statics, never shared: a client keypair offered in the server
// role is only accepted by a peer that pinned that client identity — the
// honest server rejects it (plan Task 8, spec invariant 1).
func TestClientKeypairCannotImpersonateServer(t *testing.T) {
	victim := genKey(t) // a client's keypair
	ck, sk := genKey(t), genKey(t)
	if bytes.Equal(ck.Public, sk.Public) {
		t.Fatal("client and server statics are identical")
	}

	t.Run("honest server rejects", func(t *testing.T) {
		cli, srv := net.Pipe()
		srvErr := make(chan error, 1)
		go func() {
			_, _, _, err := ServerStream(srv, &sk)
			srvErr <- err
			_ = srv.Close()
		}()
		st, _, err := ClientStream(cli, &ck, pub32(victim)) // pins a client pub
		if err == nil {
			if st != nil {
				_ = st.Close()
			}
			t.Fatal("handshake succeeded against the honest server")
		}
		select {
		case serr := <-srvErr:
			if serr == nil || !strings.Contains(serr.Error(), "handshake failed") {
				t.Fatalf("server error = %v, want containing %q", serr, "handshake failed")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("server hung")
		}
	})

	t.Run("pinned client keypair completes", func(t *testing.T) {
		// The same victim keypair, now actually offered as responder, is
		// accepted — which is exactly why pinning the *server's* key is
		// what prevents impersonation.
		cli, srv := net.Pipe()
		srvErr := make(chan error, 1)
		go func() {
			st, _, _, err := ServerStream(srv, &victim)
			if err == nil {
				_ = st.Close()
			}
			srvErr <- err
			_ = srv.Close()
		}()
		st, _, err := ClientStream(cli, &ck, pub32(victim))
		if err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		_ = st.Close()
		if serr := <-srvErr; serr != nil {
			t.Fatalf("server handshake: %v", serr)
		}
	})
}

// Split reader/writer handshake + exchange (the HTTP bodies path, Task 13).
func TestSplitStream(t *testing.T) {
	ck, sk := genKey(t), genKey(t)
	clientW, serverR := net.Pipe() // client → server
	serverW, clientR := net.Pipe() // server → client

	type res struct {
		stream *Stream
		pub    [32]byte
		hash   []byte
		err    error
	}
	resCh := make(chan res, 1)
	go func() {
		st, pub, hh, err := ServerStreamSplit(serverR, serverW, &sk)
		if err == nil {
			buf := make([]byte, 4)
			if _, rerr := io.ReadFull(st, buf); rerr == nil {
				_, _ = st.Write(buf) // echo
			}
			_ = st.Close()
		}
		resCh <- res{stream: st, pub: pub, hash: hh, err: err}
		_ = serverR.Close()
		_ = serverW.Close()
	}()

	cst, clientHash, err := ClientStreamSplit(clientR, clientW, &ck, pub32(sk))
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if _, err := cst.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(cst, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q", echo)
	}
	_ = cst.Close()

	var sr res
	select {
	case sr = <-resCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server timed out")
	}
	if sr.err != nil {
		t.Fatalf("server handshake: %v", sr.err)
	}
	if !bytes.Equal(clientHash, sr.hash) {
		t.Fatal("handshake hash mismatch on split streams")
	}
	if !bytes.Equal(sr.pub[:], ck.Public) {
		t.Fatal("server extracted the wrong client static")
	}
}

// One-shot datagram handshake: equal transport keys, extracted client static,
// msg1 carries no application payload (≤300 B), oversized msg1 rejected.
func TestDatagramHandshake(t *testing.T) {
	ck, sk := genKey(t), genKey(t)
	msg1, dc, err := HandshakeDatagramClient(&ck, pub32(sk))
	if err != nil {
		t.Fatalf("client msg1: %v", err)
	}
	if len(msg1) > 300 {
		t.Fatalf("msg1 is %d bytes — handshake must carry no application payload", len(msg1))
	}

	msg2, clientPub, serverKey, _, err := HandshakeDatagramServer(&sk, msg1)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	if len(msg2) > 300 {
		t.Fatalf("msg2 is %d bytes — handshake must carry no application payload", len(msg2))
	}
	clientKey, err := dc.Finish(msg2)
	if err != nil {
		t.Fatalf("client finish: %v", err)
	}
	if !bytes.Equal(clientKey, serverKey) {
		t.Fatalf("transport keys differ:\nclient %x\nserver %x", clientKey, serverKey)
	}
	if len(serverKey) != 32 {
		t.Fatalf("transport key is %d bytes, want 32", len(serverKey))
	}
	if !bytes.Equal(clientPub[:], ck.Public) {
		t.Fatal("server extracted the wrong client static")
	}

	// Anti-amplification: msg1 beyond the datagram cap is refused before
	// any parsing work happens.
	if _, _, _, _, err := HandshakeDatagramServer(&sk, make([]byte, maxDatagram+1)); err == nil {
		t.Fatal("oversized msg1 accepted")
	}
	// Wrong pinned key: server rejects the client's msg1.
	otherPub := pub32(genKey(t))
	msgA, _, err := HandshakeDatagramClient(&ck, otherPub)
	if err != nil {
		t.Fatalf("client msg1: %v", err)
	}
	if _, _, _, _, err := HandshakeDatagramServer(&sk, msgA); err == nil || !strings.Contains(err.Error(), "handshake failed") {
		t.Fatalf("server error = %v, want containing %q", err, "handshake failed")
	}
}

// Explicit-nonce packet AEAD: in-order round-trip, reordered delivery both
// decrypts, duplicate seq decrypts to the same plaintext (dedup is Task 14's
// job), flipped bit fails.
func TestPacketAEAD(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	p, err := NewPacketAEAD(key)
	if err != nil {
		t.Fatalf("NewPacketAEAD: %v", err)
	}
	if _, err := NewPacketAEAD(key[:16]); err == nil {
		t.Fatal("short key accepted")
	}

	// In-order round-trip.
	ct := p.Seal(1, []byte("hello"))
	pt, err := p.Open(1, ct)
	if err != nil || string(pt) != "hello" {
		t.Fatalf("round-trip: %q %v", pt, err)
	}

	// Reordered delivery: seq 5 before seq 4 — both decrypt.
	ct4 := p.Seal(4, []byte("four"))
	ct5 := p.Seal(5, []byte("five"))
	if pt, err := p.Open(5, ct5); err != nil || string(pt) != "five" {
		t.Fatalf("seq 5 out of order: %q %v", pt, err)
	}
	if pt, err := p.Open(4, ct4); err != nil || string(pt) != "four" {
		t.Fatalf("seq 4 after seq 5: %q %v", pt, err)
	}

	// Duplicate seq decrypts to the same plaintext.
	if pt, err := p.Open(4, ct4); err != nil || string(pt) != "four" {
		t.Fatalf("duplicate seq: %q %v", pt, err)
	}

	// Wrong sequence number under the same ciphertext fails.
	if _, err := p.Open(6, ct4); err == nil {
		t.Fatal("wrong seq accepted")
	}

	// Any tamper fails.
	bad := append([]byte(nil), ct...)
	bad[0] ^= 0xff
	if _, err := p.Open(1, bad); err == nil {
		t.Fatal("flipped bit accepted")
	}
	if _, err := p.Open(1, ct[:5]); err == nil {
		t.Fatal("truncated datagram accepted")
	}
}
