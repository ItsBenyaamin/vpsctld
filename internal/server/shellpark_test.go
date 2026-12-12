package server

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"vpscontroller/internal/config"
	"vpscontroller/internal/protocol"
)

// openShellConn dials one shell session with the given ShellID and returns
// after the Ack — the shape every reconnect takes.
func openShellConn(t *testing.T, c *Core, dev config.Device, shellID string) (net.Conn, chan error) {
	t.Helper()
	cli, done := startConn(c, ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub})
	challenge(t, cli)
	hello(t, cli, protocol.Hello{
		Session: "shell", OpID: hexOpID(t), Cols: 80, Rows: 24, ShellID: shellID,
	})
	if typ, payload := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want Ack, got %#02x %s", typ, payload)
	}
	return cli, done
}

// parkedIDs lists the currently parked shells (in-package test access).
func parkedIDs(c *Core) []string {
	c.shells.mu.Lock()
	defer c.shells.mu.Unlock()
	ids := make([]string, 0, len(c.shells.parked))
	for id := range c.shells.parked {
		ids = append(ids, id)
	}
	return ids
}

// waitEcho reads until the PTY echoes substr (the typed command), proving
// the input reached the shell instead of sleeping a fixed interval.
func waitEcho(t *testing.T, cli net.Conn, out *[]byte, substr string) {
	t.Helper()
	readUntil(t, cli, out, func(_ protocol.Type, _ []byte) bool {
		return bytes.Contains(*out, []byte(substr))
	})
}

// waitParkedOutput polls the parked shell's buffered backlog until it
// contains substr — i.e. the command produced it while nobody was
// attached — instead of sleeping a fixed interval.
func waitParkedOutput(t *testing.T, c *Core, id, substr string) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for {
		c.shells.mu.Lock()
		ps, ok := c.shells.parked[id]
		c.shells.mu.Unlock()
		if ok {
			ps.run.sink.mu.Lock()
			found := false
			for _, fr := range ps.run.sink.buf {
				if bytes.Contains(fr, []byte(substr)) {
					found = true
					break
				}
			}
			ps.run.sink.mu.Unlock()
			if found {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("parked output %q never appeared for shell %s", substr, id)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// shrinkParkTTL shortens the parking window for one test and restores it.
func shrinkParkTTL(t *testing.T, d time.Duration) {
	t.Helper()
	old := shellParkTTL
	shellParkTTL = d
	t.Cleanup(func() { shellParkTTL = old })
}

func waitClosed(t *testing.T, done <-chan error, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatalf("%s: session did not end", what)
	}
}

func exitZero(t *testing.T, cli net.Conn, out *[]byte) {
	t.Helper()
	writeStdin(t, cli, "exit\n")
	readUntil(t, cli, out, func(typ protocol.Type, payload []byte) bool {
		if typ != protocol.TypeExit {
			return false
		}
		if code := exitCode(t, payload); code != 0 {
			t.Fatalf("shell exit code %d, want 0", code)
		}
		return true
	})
}

// partialErrWriter consumes a prefix of the first frame it is handed and
// then errors, simulating a TCP conn dying mid-write (an in-memory buffer
// writer such as respConn never behaves this way).
type partialErrWriter struct {
	buf bytes.Buffer
	n   int
}

func (w *partialErrWriter) Write(p []byte) (int, error) {
	if w.buf.Len() == 0 {
		m := w.n
		if m > len(p) {
			m = len(p)
		}
		w.buf.Write(p[:m])
		return m, errors.New("boom mid-frame")
	}
	return 0, errors.New("boom")
}

// N3: a flush interrupted mid-frame must NOT requeue that frame whole —
// its prefix already reached the (dead) transport, so a whole-frame replay
// on the next attachment would duplicate the prefix. The frame is dropped
// (counted in drops), later frames stay queued, and the sink detaches.
func TestShellFlushPartialFrameNotReplayed(t *testing.T) {
	sink := newShellSink()
	pw := &partialErrWriter{n: 5}
	fw := newFrameWriter(pw)
	gen := sink.attach(fw, nil)

	frame1 := []byte("frame-one-payload")
	frame2 := []byte("frame-two")
	sink.mu.Lock()
	sink.bufferLocked(frame1)
	sink.bufferLocked(frame2)
	sink.mu.Unlock()

	sink.flush(gen)

	if !bytes.Equal(pw.buf.Bytes(), frame1[:5]) {
		t.Fatalf("wire = %q, want only the 5-byte prefix %q", pw.buf.Bytes(), frame1[:5])
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.fw != nil {
		t.Fatal("sink still attached after a partial-frame write error, want detach")
	}
	if len(sink.buf) != 1 || !bytes.Equal(sink.buf[0], frame2) {
		t.Fatalf("backlog = %q, want only frame-two queued whole (frame-one dropped, not replayed)", sink.buf)
	}
	if sink.drops != len(frame1) {
		t.Fatalf("drops = %d, want %d (the dropped partial frame)", sink.drops, len(frame1))
	}
}

// A transport that dies without TypeDetach must park the PTY, not kill it: the
// reconnect carries the same ShellID, resumes the same shell (its state
// survives), and receives the output the command produced while nothing was
// attached.
func TestShellParksAndReattaches(t *testing.T) {
	c, dev := testCore(t)
	cli, done := openShellConn(t, c, dev, "shell-park-1")

	var out []byte
	writeStdin(t, cli, "export MARK=kept\n")
	writeStdin(t, cli, "sleep 0.4; echo parked-ran-$MARK\n")
	waitEcho(t, cli, &out, "sleep 0.4") // command reached the PTY
	_ = cli.Close()
	waitClosed(t, done, "parking")
	// It runs with nobody attached: parked backlog must gain the echo.
	waitParkedOutput(t, c, "shell-park-1", "parked-ran-kept")

	cli2, done2 := openShellConn(t, c, dev, "shell-park-1")
	defer cli2.Close()

	readUntil(t, cli2, &out, func(_ protocol.Type, _ []byte) bool {
		return bytes.Contains(out, []byte("parked-ran-kept"))
	})
	writeStdin(t, cli2, "echo still=$MARK\n")
	readUntil(t, cli2, &out, func(_ protocol.Type, _ []byte) bool {
		return bytes.Contains(out, []byte("still=kept"))
	})
	exitZero(t, cli2, &out)
	waitClosed(t, done2, "exit after reattach")
}

// Ctrl+] is the ssh-like ending: it must kill the tree at once and park
// nothing, or the shell would linger for the whole grace window.
func TestShellDetachKillsInsteadOfParking(t *testing.T) {
	c, dev := testCore(t)
	cli, done := openShellConn(t, c, dev, "shell-detach-1")
	// The server writes the Exit frame; a client that stopped reading would
	// block that write instead of letting the session end.
	drainFrames(cli)
	defer cli.Close()
	writeStdin(t, cli, "sleep 30\n")
	if err := protocol.WriteFrame(cli, protocol.TypeDetach, nil); err != nil {
		t.Fatalf("detach: %v", err)
	}
	waitClosed(t, done, "detach")
	if ids := parkedIDs(c); len(ids) != 0 {
		t.Fatalf("detach parked %v, want nothing", ids)
	}
	release, ok := c.acquireSlot()
	if !ok {
		t.Fatal("session slot was not released after detach")
	}
	release()
}

// A parked shell is a courtesy, not a promise: past the TTL the process is
// torn down and the next connection starts a fresh shell.
func TestParkedShellExpires(t *testing.T) {
	shrinkParkTTL(t, 300*time.Millisecond)
	c, dev := testCore(t)
	cli, done := openShellConn(t, c, dev, "shell-park-ttl")
	var out []byte
	writeStdin(t, cli, "sleep 60\n")
	waitEcho(t, cli, &out, "sleep 60")
	_ = cli.Close()
	waitClosed(t, done, "parking")
	if ids := parkedIDs(c); len(ids) != 1 {
		t.Fatalf("parked = %v, want exactly this shell", ids)
	}
	deadline := time.Now().Add(6 * time.Second)
	for {
		if ids := parkedIDs(c); len(ids) == 0 {
			return // expired and reaped
		}
		if time.Now().After(deadline) {
			t.Fatalf("parked shell outlived its %s TTL", shellParkTTL)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// A parked shell that exits on its own (`exit`, or a crashed command) must be
// reaped and dropped from the registry, not linger as a zombie for the TTL.
func TestParkedShellExitIsReaped(t *testing.T) {
	c, dev := testCore(t)
	cli, done := openShellConn(t, c, dev, "shell-park-exit")
	// Long enough that the park happens first, short enough for a test.
	var out []byte
	writeStdin(t, cli, "sleep 1; exit\n")
	waitEcho(t, cli, &out, "sleep 1; exit")
	_ = cli.Close()
	waitClosed(t, done, "parking")
	if ids := parkedIDs(c); len(ids) != 1 {
		t.Fatalf("parked = %v, want the exited-soon shell", ids)
	}
	deadline := time.Now().Add(6 * time.Second)
	for len(parkedIDs(c)) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("a shell that exited while parked stayed in the registry")
		}
		time.Sleep(25 * time.Millisecond)
	}

	// The id must start a fresh shell now — nothing is left to reattach.
	cli2, done2 := openShellConn(t, c, dev, "shell-park-exit")
	defer cli2.Close()
	writeStdin(t, cli2, "echo fresh-$((1+1))\n")
	readUntil(t, cli2, &out, func(_ protocol.Type, _ []byte) bool {
		return bytes.Contains(out, []byte("fresh-2"))
	})
	exitZero(t, cli2, &out)
	waitClosed(t, done2, "exit of the fresh shell")
}

// A reconnect can arrive before the daemon noticed the old transport died
// (the client's read deadline is shorter than the liveness watchdog). The
// stale attachment is evicted and the reconnect resumes the shell instead of
// being refused as "server busy" — which is fatal for a shell.
func TestShellReconnectEvictsStaleAttachment(t *testing.T) {
	c, dev := testCore(t)
	cli1, done1 := openShellConn(t, c, dev, "shell-evict-1")
	defer cli1.Close()

	var out []byte
	writeStdin(t, cli1, "export MARK=evicted\n")
	// cli1 stays open: the transport is dead but undetected, exactly like a
	// silently blackholed link.
	cli2, done2 := openShellConn(t, c, dev, "shell-evict-1")
	defer cli2.Close()
	waitClosed(t, done1, "eviction of the stale attachment")

	out = nil
	writeStdin(t, cli2, "echo m=$MARK\n")
	readUntil(t, cli2, &out, func(_ protocol.Type, _ []byte) bool {
		return bytes.Contains(out, []byte("m=evicted"))
	})
	exitZero(t, cli2, &out)
	waitClosed(t, done2, "exit after eviction")
}
