package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"vpscontroller/internal/vault"
)

// Every attempt must appear in the message, but ONLY the last one may
// classify the error — a cause from an earlier carriage must never turn a
// transport failure into an identity/busy verdict (or vice versa).
func TestCollapseReportsAllCausesButAnchorsTheLast(t *testing.T) {
	first := errors.New("front said 404")
	last := errors.New("connection reset by peer")

	got := collapse([]cause{
		{label: "wsn@example.com", err: first},
		{label: "wsn@203.0.113.7", err: last},
	})
	want := "wsn@example.com: front said 404; wsn@203.0.113.7: connection reset by peer"
	if got == nil || got.Error() != want {
		t.Fatalf("Error() = %v, want %q", got, want)
	}
	if !errors.Is(got, last) {
		t.Error("must unwrap to the last cause")
	}
	if errors.Is(got, first) {
		t.Error("earlier cause must stay display-only (errors.Is leaked through)")
	}
}

// One attempt is the common case and must not be re-wrapped: identical
// value, identical message, identical classification.
func TestCollapseSingleCauseIsReturnedVerbatim(t *testing.T) {
	one := errors.New("boom")
	if got := collapse([]cause{{label: "tcp", err: one}}); got != one {
		t.Fatalf("collapse(1) = %#v, want the cause itself", got)
	}
	if got := collapse([]cause{{label: "a", err: nil}, {label: "b", err: nil}}); got != nil {
		t.Fatalf("collapse(nil-only) = %v, want nil", got)
	}
	if got := collapse(nil); got != nil {
		t.Fatalf("collapse(empty) = %v, want nil", got)
	}
}

// A multi-address dial names both legs instead of silently dropping the
// first one.
func TestDialAddrsNamesEveryAddress(t *testing.T) {
	p := vault.Profile{Host: "h.example.com", IP: "203.0.113.5", Port: 443}
	ctx := context.Background()

	conn, err := dialAddrs(ctx, p, "", func(_ context.Context, addr string) (io.ReadWriteCloser, error) {
		return nil, fmt.Errorf("dial %s failed", addr)
	})
	if err == nil {
		t.Fatalf("conn = %v, want an error", conn)
	}
	msg := err.Error()
	for _, want := range []string{"h.example.com: dial h.example.com failed", "203.0.113.5: dial 203.0.113.5 failed"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q is missing %q", msg, want)
		}
	}
	if errors.Is(err, ErrServerIdentity) {
		t.Error("transport causes must not classify as an identity failure")
	}
}

// The headline case: a walk failure lists every protocol, not only the last
// one that happened to fail.
func TestWithFailoverReportsEveryProtocol(t *testing.T) {
	tcpDead := errors.New("tcp dead")
	wsDead := errors.New("ws dead")
	pairs := []dialPair{{Addr: "h.example.com", Proto: "tcp"}, {Addr: "h.example.com", Proto: "ws"}}

	_, err := withFailover(context.Background(), vault.Profile{ID: "p2", Host: "h.example.com", Port: 1},
		pairs, nil, func(ctx context.Context, _ vault.Profile, proto string) error {
			if proto == "tcp" {
				return tcpDead
			}
			return wsDead
		})
	if err == nil {
		t.Fatal("want an error")
	}
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v, want ErrUnreachable", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "tcp@h.example.com: tcp dead") || !strings.Contains(msg, "ws@h.example.com: ws dead") {
		t.Fatalf("message %q must list every protocol", msg)
	}
	if !errors.Is(err, wsDead) {
		t.Error("must unwrap to the last cause")
	}
	if errors.Is(err, tcpDead) {
		t.Error("an earlier protocol must stay display-only")
	}
}

// wsn has three carriages on a domain when cleartext is enabled (443, 80,
// app port) and the failing one was never the one reported: the last
// carriage drowned out the 502/404 that actually explain the failure.
func TestWSNCarriagesAllReported(t *testing.T) {
	old := attemptTimeout
	attemptTimeout = 300 * time.Millisecond
	t.Cleanup(func() { attemptTimeout = old })

	// Nothing listens locally on these ports: every carriage fails fast
	// with its own URL, with no external traffic.
	_, err := dialWSNClear(context.Background(), "127.0.0.1", wsnAttempts(9, true, true, true),
		wsnDialOptions{path: "/testpath"})
	if err == nil {
		t.Fatal("want an error")
	}
	msg := err.Error()
	for _, want := range []string{
		"wsn dial ws://127.0.0.1:80: ",
		"wsn dial wss://127.0.0.1:443: ",
		"wsn dial ws://127.0.0.1:9: ",
		"/testpath",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q is missing carriage %s", msg, want)
		}
	}
}
