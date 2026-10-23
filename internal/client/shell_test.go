package client

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/shellpalette"
)

// Ctrl+] must stop the session as a clean detach (errDetach) — never a
// "connection lost" that shellLoop would reconnect from.
func TestRunShellPumpsDetach(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	stdinCh := make(chan []byte, 1)
	stdinCh <- []byte{detachByte}
	done := make(chan struct{})
	defer close(done)
	_, err := runShellPumps(c1, stdinCh, done, nil, io.Discard, nil, nil)
	if err != errDetach {
		t.Fatalf("err = %v, want errDetach", err)
	}
}

// A SIGWINCH emits one TypeResize frame with the current size.
func TestWatchResizeEmitsFrame(t *testing.T) {
	old := termSize
	termSize = func(int) (int, int, error) { return 81, 24, nil }
	t.Cleanup(func() { termSize = old })

	pr, pw := io.Pipe()
	defer pr.Close()
	fw := protocol.NewFrameWriter(pw)
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})
	go watchResize(sig, fw, 0, done)
	defer close(done)

	sig <- syscall.SIGWINCH
	type res struct {
		rs  protocol.Resize
		err error
	}
	ch := make(chan res, 1)
	go func() {
		var rs protocol.Resize
		typ, payload, err := protocol.ReadFrame(pr)
		if err == nil && typ == protocol.TypeResize {
			err = json.Unmarshal(payload, &rs)
		}
		ch <- res{rs, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("read frame: %v", r.err)
		}
		if r.rs.Cols != 81 || r.rs.Rows != 24 {
			t.Fatalf("resize = %+v, want 81x24", r.rs)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no TypeResize frame")
	}
}

// stop() must release os.Stdin: after it, late bytes never surface on the
// channel (the TUI's input reader owns the fd again — the frozen-TUI bug
// was a leftover pump racing it forever).
func TestStdinPumpStopReleasesReader(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = pr
	t.Cleanup(func() { os.Stdin = old; _ = pr.Close(); _ = pw.Close() })
	ch, stop := startStdinPump(nil)
	stop()
	if _, err := pw.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	select {
	case d, ok := <-ch:
		if ok && len(d) > 0 {
			t.Fatalf("pump delivered %q after stop", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pump did not shut down")
	}
}

// Remote output lands on the out writer (stdout for the CLI, tee'd for
// the TUI) after the PTY filter.
func TestRunShellPumpsWritesOut(t *testing.T) {
	c1, c2 := net.Pipe()
	go func() {
		fw := protocol.NewFrameWriter(c2)
		_ = fw.Write(protocol.TypeStdout, []byte("hello\n"))
		_ = fw.JSON(protocol.TypeExit, protocol.ExitMsg{Code: 3})
		_ = c2.Close()
	}()
	var buf bytes.Buffer
	stdinCh := make(chan []byte)
	done := make(chan struct{})
	code, err := runShellPumps(c1, stdinCh, done, nil, &buf, nil, nil)
	close(done)
	if err != nil || code != 3 {
		t.Fatalf("code=%d err=%v, want 3/nil", code, err)
	}
	if got := buf.String(); got != "hello\n" {
		t.Fatalf("out = %q, want %q", got, "hello\n")
	}
}

// Ctrl+P inside a live shell opens the palette and injects the expanded
// command as one Stdin frame; bytes before Ctrl+P are forwarded first.
func TestRunShellPumpsPalette(t *testing.T) {
	old := paletteWriter
	paletteWriter = io.Discard
	t.Cleanup(func() { paletteWriter = old })

	c1, c2 := net.Pipe()
	defer c2.Close()
	type frame struct {
		typ protocol.Type
		val string
	}
	frames := make(chan frame, 4)
	go func() {
		fw := protocol.NewFrameWriter(c2)
		for {
			typ, payload, err := protocol.ReadFrame(c2)
			if err != nil {
				return
			}
			frames <- frame{typ, string(payload)}
			if typ == protocol.TypeStdin && string(payload) == "echo 'x'\n" {
				_ = fw.JSON(protocol.TypeExit, protocol.ExitMsg{Code: 0})
				_ = c2.Close()
				return
			}
		}
	}()

	stdinCh := make(chan []byte, 4)
	stdinCh <- []byte{'a', paletteByte}
	stdinCh <- []byte("\r")
	stdinCh <- []byte("x\r")
	done := make(chan struct{})
	cfg := &shellpalette.Config{Items: []shellpalette.Item{{Name: "e", Cmd: "echo {v}"}}}
	code, err := runShellPumps(c1, stdinCh, done, nil, io.Discard, nil, cfg)
	close(done)
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	var got []string
	for i := 0; i < 2; i++ {
		select {
		case f := <-frames:
			if f.typ != protocol.TypeStdin {
				t.Fatalf("frame type = %d, want stdin", f.typ)
			}
			got = append(got, f.val)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for stdin frames")
		}
	}
	if got[0] != "a" || got[1] != "echo 'x'\n" {
		t.Fatalf("stdin frames = %q", got)
	}
}
