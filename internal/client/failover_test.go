package client

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"vpscontroller/internal/vault"
)

// (a) preferred ws is transport-dead: notices fire for each skipped
// protocol, and the first live one down the order wins.
func TestWithFailoverSkipsDeadPreferred(t *testing.T) {
	p := vault.Profile{Protocol: "ws"}
	var notices []string
	var used string
	fn := func(_ context.Context, proto string) error {
		switch proto {
		case "ws":
			return errors.New("i/o timeout")
		case "tcp":
			return errors.New("connection refused")
		case "grpc":
			used = proto
			return nil
		default:
			t.Fatalf("unexpected proto %s", proto)
			return nil
		}
	}
	notice := func(proto string, cause error, next string) {
		notices = append(notices, NoticeMessage(proto, cause, next))
	}
	gotProto, err := withFailover(context.Background(), p, "", notice, fn)
	if err != nil {
		t.Fatalf("withFailover: %v", err)
	}
	if gotProto != "grpc" || used != "grpc" {
		t.Fatalf("used proto = %q/%q, want grpc", gotProto, used)
	}
	want := []string{
		"ws unreachable (i/o timeout); trying tcp…",
		"tcp unreachable (connection refused); trying grpc…",
	}
	if len(notices) != len(want) {
		t.Fatalf("notices = %q, want %q", notices, want)
	}
	for i := range want {
		if notices[i] != want[i] {
			t.Fatalf("notice[%d] = %q, want %q", i, notices[i], want[i])
		}
	}
}

// (b) order = preferred first, then the canonical list, deduped.
func TestFailoverOrder(t *testing.T) {
	got := failoverOrder("grpc", "")
	want := []string{"grpc", "tcp", "ws", "wsn", "http", "udp"}
	if len(got) != len(want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
	if got := failoverOrder("ws", "http"); len(got) != 1 || got[0] != "http" {
		t.Fatalf("pinned order = %v, want [http]", got)
	}
}

// (c) a pinned protocol disables failover entirely — one call, ever.
func TestWithFailoverPinnedSingleProtocol(t *testing.T) {
	p := vault.Profile{Protocol: "tcp"}
	var calls int
	fn := func(context.Context, string) error {
		calls++
		return errors.New("i/o timeout")
	}
	_, err := withFailover(context.Background(), p, "http", nil, fn)
	if err == nil {
		t.Fatal("want error, got nil")
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

// (d) identity errors are definitive: no further protocol is attempted.
func TestWithFailoverIdentityIsDefinitive(t *testing.T) {
	p := vault.Profile{Protocol: "tcp"}
	var calls int
	idErr := errors.Join(ErrServerIdentity, errors.New("x509: certificate signed by unknown authority"))
	fn := func(context.Context, string) error {
		calls++
		return idErr
	}
	_, err := withFailover(context.Background(), p, "", nil, fn)
	if !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("err = %v, want ErrServerIdentity", err)
	}
	if !isDefinitive(err) {
		t.Fatal("isDefinitive(identity) = false")
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

// (e) busy is definitive with the exact stable string — the slot is
// server-wide, so no other protocol can help.
func TestWithFailoverBusyIsDefinitive(t *testing.T) {
	p := vault.Profile{Protocol: "tcp"}
	var calls int
	fn := func(context.Context, string) error {
		calls++
		return ErrServerBusy
	}
	_, err := withFailover(context.Background(), p, "", nil, fn)
	if !errors.Is(err, ErrServerBusy) {
		t.Fatalf("err = %v, want busy", err)
	}
	if err.Error() != "server busy — another session is active" {
		t.Fatalf("err string = %q", err.Error())
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

// (f) every protocol transport-dead: retryRun walks the attempt cap (clock
// injected — no sleeping), calls each protocol exactly once per attempt,
// and surfaces the last transport cause with exit class 2.
func TestRetryRunAllProtocolsDead(t *testing.T) {
	oldFns, oldSleep := protoFns, sleepFn
	t.Cleanup(func() { protoFns, sleepFn = oldFns, oldSleep })
	sleepFn = func(time.Duration) {}

	var calls int
	protoFns = map[string]runFn{}
	for _, e := range []struct{ name, cause string }{
		{"tcp", "tcp dead"},
		{"ws", "ws dead"},
		{"grpc", "grpc dead"},
		{"wsn", "wsn dead"},
		{"http", "http dead"},
		{"udp", "udp dead"},
	} {
		e := e
		protoFns[e.name] = func(context.Context, vault.Profile, []byte, string, string, io.Writer) (int, bool, error) {
			calls++
			return 0, false, errors.New(e.cause)
		}
	}
	p := vault.Profile{Protocol: "tcp"}
	code, err := retryRun(context.Background(), p, []byte("v"), "echo x", io.Discard, "", nil, nil)
	if !errors.Is(err, ErrUnreachable) || !strings.Contains(err.Error(), "udp dead") {
		t.Fatalf("err = %v, want ErrUnreachable wrapping udp dead (last in order)", err)
	}
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if want := maxRunAttempts * 6; calls != want {
		t.Fatalf("calls = %d, want %d", calls, want)
	}
}

// TestExitCode pins the CLI exit-class map (spec §7) used by vpsctl.
func TestExitCode(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{nil, 0},
		{ErrFileTooLarge, 4},
		{ErrAuthRejected, 3},
		{ErrNotAuthorized, 3},
		{ErrEnrollmentClosed, 3},
		{ErrServerIdentity, 3},
		{ErrServerBusy, 2},
		{ErrUnreachable, 2},
		{ErrShellHTTP, 2},
		{ErrUnsupportedProtocol, 2},
		{&RunInterruptedError{}, 5},
		{errors.New("boom"), 1},
	} {
		if got := ExitCode(tc.err); got != tc.code {
			t.Errorf("ExitCode(%v) = %d, want %d", tc.err, got, tc.code)
		}
	}
}
