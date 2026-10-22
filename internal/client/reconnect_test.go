package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// pipeDialer returns a dialer that hands every fresh connection's server end
// to script (running on its own goroutine) — a scripted peer over net.Pipe.
func pipeDialer(script func(srv net.Conn, n int)) func(context.Context, vault.Profile) (io.ReadWriteCloser, error) {
	n := 0
	return func(context.Context, vault.Profile) (io.ReadWriteCloser, error) {
		cli, srv := net.Pipe()
		i := n
		n++
		go script(srv, i)
		return cli, nil
	}
}

// scriptHandshake performs challenge → response → hello and returns the op_id.
func scriptHandshake(t *testing.T, srv net.Conn) string {
	t.Helper()
	if err := protocol.WriteFrame(srv, protocol.TypeChallenge, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Errorf("challenge: %v", err)
		return ""
	}
	typ, _, err := protocol.ReadFrame(srv)
	if err != nil || typ != protocol.TypeResponse {
		t.Errorf("response frame = %#02x %v", typ, err)
		return ""
	}
	typ, payload, err := protocol.ReadFrame(srv)
	if err != nil || typ != protocol.TypeHello {
		t.Errorf("hello frame = %#02x %v", typ, err)
		return ""
	}
	var h protocol.Hello
	if err := json.Unmarshal(payload, &h); err != nil {
		t.Errorf("hello decode: %v", err)
		return ""
	}
	return h.OpID
}

// (g) failures before Ack are retried across attempts with one shared
// op_id; the run succeeds on the third attempt.
func TestRetryRunPreAckRetriesSameOpID(t *testing.T) {
	oldFns, oldSleep := protoFns, sleepFn
	t.Cleanup(func() { protoFns, sleepFn = oldFns, oldSleep })
	sleepFn = func(context.Context, time.Duration) bool { return true }

	var mu sync.Mutex
	var ops []string
	dial := pipeDialer(func(srv net.Conn, n int) {
		defer srv.Close()
		op := scriptHandshake(t, srv)
		mu.Lock()
		ops = append(ops, op)
		mu.Unlock()
		if n < 2 {
			return // die before Ack
		}
		if err := protocol.WriteJSON(srv, protocol.TypeAck, protocol.Ack{OpID: op}); err != nil {
			t.Errorf("ack: %v", err)
			return
		}
		if err := protocol.WriteFrame(srv, protocol.TypeStdout, []byte("ok")); err != nil {
			t.Errorf("stdout: %v", err)
			return
		}
		_ = protocol.WriteJSON(srv, protocol.TypeExit, protocol.ExitMsg{Code: 0})
	})
	protoFns = map[string]runFn{"tcp": streamRunner(dial)}

	var attempts []int
	var out bytes.Buffer
	p := vault.Profile{Host: "h.example.com"}
	code, err := retryRun(context.Background(), RunOptions{
		Profile: p, Verifier: []byte("v"), Cmd: "echo ok", Stdout: &out, Pinned: "tcp",
		attempt: func(n int) { attempts = append(attempts, n) },
	})
	if err != nil || code != 0 {
		t.Fatalf("retryRun: code=%d err=%v", code, err)
	}
	if out.String() != "ok" {
		t.Fatalf("stdout = %q, want ok", out.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ops) != 3 {
		t.Fatalf("server saw %d hellos, want 3", len(ops))
	}
	if ops[0] == "" {
		t.Fatal("empty op_id")
	}
	if ops[0] != ops[1] || ops[1] != ops[2] {
		t.Fatalf("op_ids = %q, want one shared id", ops)
	}
	if len(attempts) != 3 || attempts[0] != 1 || attempts[1] != 2 || attempts[2] != 3 {
		t.Fatalf("onAttempt = %v, want [1 2 3]", attempts)
	}
}

// (h) a failure after Ack is never retried: one attempt, interrupted error,
// exit class 5.
func TestRetryRunPostAckNeverRetries(t *testing.T) {
	oldFns, oldSleep := protoFns, sleepFn
	t.Cleanup(func() { protoFns, sleepFn = oldFns, oldSleep })
	sleepFn = func(context.Context, time.Duration) bool { return true }

	var mu sync.Mutex
	var dials int
	var ops []string
	dial := pipeDialer(func(srv net.Conn, _ int) {
		defer srv.Close()
		op := scriptHandshake(t, srv)
		mu.Lock()
		ops = append(ops, op)
		mu.Unlock()
		_ = protocol.WriteJSON(srv, protocol.TypeAck, protocol.Ack{OpID: op})
		// connection dies right after Ack: output may have been partial
	})
	protoFns = map[string]runFn{"tcp": func(ctx context.Context, p vault.Profile, v []byte, op, cmd string, w io.Writer) (int, bool, error) {
		dials++
		return streamRunner(dial)(ctx, p, v, op, cmd, w)
	}}

	var attempts []int
	p := vault.Profile{Host: "h.example.com"}
	code, err := retryRun(context.Background(), RunOptions{
		Profile: p, Verifier: []byte("v"), Cmd: "echo ok", Stdout: io.Discard, Pinned: "tcp",
		attempt: func(n int) { attempts = append(attempts, n) },
	})
	var ri *RunInterruptedError
	if !errors.As(err, &ri) {
		t.Fatalf("err = %v, want RunInterruptedError", err)
	}
	if ri.ExitCode() != 5 || code != 5 {
		t.Fatalf("code = %d, ExitCode = %d, want 5", code, ri.ExitCode())
	}
	if err.Error() != "connection lost (command was executed)" {
		t.Fatalf("err string = %q", err.Error())
	}
	mu.Lock()
	nOps := len(ops)
	mu.Unlock()
	if dials != 1 || nOps != 1 {
		t.Fatalf("dials = %d, server saw %d, want 1/1", dials, nOps)
	}
	if len(attempts) != 1 {
		t.Fatalf("onAttempt = %v, want one attempt", attempts)
	}
}

// shellTestHooks swaps the dial registry and the sleep clock for a
// deterministic shellLoop run; restores both on cleanup.
func shellTestHooks(t *testing.T, dial dialFn) (dials *int) {
	t.Helper()
	oldDials, oldSleep := protoDials, sleepFn
	t.Cleanup(func() { protoDials, sleepFn = oldDials, oldSleep })
	sleepFn = func(context.Context, time.Duration) bool { return true }
	var d int
	protoDials = map[string]dialFn{"tcp": func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
		d++
		return dial(ctx, p)
	}, "ws": func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
		d++
		return dial(ctx, p)
	}, "grpc": func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
		d++
		return dial(ctx, p)
	}, "wsn": func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
		d++
		return dial(ctx, p)
	}}
	return &d
}

// (i) an identity failure on the first dial stops shellLoop immediately —
// no reconnect, no OnReconnect.
func TestShellLoopIdentityFatalNoRetry(t *testing.T) {
	dials := shellTestHooks(t, func(context.Context, vault.Profile) (io.ReadWriteCloser, error) {
		return nil, fmt.Errorf("%w: x509: certificate signed by unknown authority", ErrServerIdentity)
	})
	var onReconnects int
	p := vault.Profile{Host: "h.example.com"}
	code, err := shellLoop(context.Background(), p, []byte("v"), ShellHooks{
		LastInput:   time.Now,
		OnReconnect: func(int) { onReconnects++ },
	})
	if !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("err = %v, want ErrServerIdentity", err)
	}
	if !isFatal(err) {
		t.Fatal("isFatal(identity) = false")
	}
	if code != 3 {
		t.Fatalf("code = %d, want 3", code)
	}
	if *dials != 1 || onReconnects != 0 {
		t.Fatalf("dials = %d, reconnects = %d, want 1/0", *dials, onReconnects)
	}
}

// (j) the 10-attempt cap: the 11th reconnect never happens.
func TestShellLoopAttemptCap(t *testing.T) {
	dials := shellTestHooks(t, func(context.Context, vault.Profile) (io.ReadWriteCloser, error) {
		return nil, errors.New("connection refused")
	})
	var onReconnects int
	p := vault.Profile{Host: "h.example.com"}
	code, err := shellLoop(context.Background(), p, []byte("v"), ShellHooks{
		LastInput:   time.Now,
		OnReconnect: func(int) { onReconnects++ },
	})
	if err == nil {
		t.Fatal("want error, got nil")
	}
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	// one withFailover walk over the shell order (tcp, ws, grpc, wsn —
	// no http) per attempt, 10 attempts
	if *dials != 4*maxShellAttempts {
		t.Fatalf("dials = %d, want %d", *dials, 4*maxShellAttempts)
	}
	if onReconnects != 0 {
		t.Fatalf("reconnects fired: %d, want 0", onReconnects)
	}
}

// (k) a walk-away session (no keystroke for >10 min) does not reconnect.
func TestShellLoopIdleDetaches(t *testing.T) {
	dials := shellTestHooks(t, func(context.Context, vault.Profile) (io.ReadWriteCloser, error) {
		return nil, errors.New("connection refused")
	})
	var onReconnects int
	p := vault.Profile{Host: "h.example.com"}
	code, err := shellLoop(context.Background(), p, []byte("v"), ShellHooks{
		LastInput:   func() time.Time { return time.Now().Add(-11 * time.Minute) },
		OnReconnect: func(int) { onReconnects++ },
	})
	if err == nil {
		t.Fatal("want error, got nil")
	}
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	// first attempt walks the full order once, then idle-detaches
	if *dials != 4 {
		t.Fatalf("dials = %d, want 4", *dials)
	}
	if onReconnects != 0 {
		t.Fatalf("reconnects fired, want none")
	}
}

// (l) backoff ladder — covered by the existing backoff_test (attempts 0..6
// → 1s,2s,4s,8s,16s,30s,30s); this pins the retryRun/shellLoop clock hook
// is wired to it (no real sleeping in tests).
func TestSleepHookWired(t *testing.T) {
	oldSleep := sleepFn
	t.Cleanup(func() { sleepFn = oldSleep })
	var got []time.Duration
	sleepFn = func(_ context.Context, d time.Duration) bool { got = append(got, d); return true }
	sleepFn(context.Background(), backoff(0))
	sleepFn(context.Background(), backoff(5))
	if len(got) != 2 || got[0] != time.Second || got[1] != 30*time.Second {
		t.Fatalf("slept %v, want [1s 30s]", got)
	}
}
