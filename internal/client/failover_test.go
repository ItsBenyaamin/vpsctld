package client

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vpscontroller/internal/vault"
)

// (a) dead protocols in the walk are skipped with notices, and the first
// live pair wins.
func TestWithFailoverSkipsDeadProtocols(t *testing.T) {
	pairs := []dialPair{{Addr: "h", Proto: "ws"}, {Addr: "h", Proto: "tcp"}, {Addr: "h", Proto: "grpc"}}
	var notices []string
	var used string
	fn := func(_ context.Context, _ vault.Profile, proto string) error {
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
	gotProto, err := withFailover(context.Background(), vault.Profile{}, pairs, notice, fn)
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

// (b) failoverOrder: pinned → [X] only; else the canonical ladder.
func TestFailoverOrder(t *testing.T) {
	got := failoverOrder("")
	want := []string{"tcp", "ws", "grpc", "wsn", "http"}
	if len(got) != len(want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
	if got := failoverOrder("http"); len(got) != 1 || got[0] != "http" {
		t.Fatalf("pinned order = %v, want [http]", got)
	}
}

// (b2) dialPairs: every protocol on the preferred address, then every
// protocol on the fallback; filter drops protocols everywhere.
func TestDialPairs(t *testing.T) {
	p := vault.Profile{Host: "h.example.com", IP: "10.0.0.1"}
	got := dialPairs(p, "", "", nil)
	if len(got) != 10 { // 2 addrs × 5 protos
		t.Fatalf("len(pairs) = %d, want 10", len(got))
	}
	if got[0].Addr != "10.0.0.1" || got[0].Proto != "tcp" { // no ReverseProxy → IP first
		t.Fatalf("pairs[0] = %+v, want {10.0.0.1 tcp}", got[0])
	}
	if got[5].Addr != "h.example.com" {
		t.Fatalf("pairs[5] = %+v, want domain group start", got[5])
	}
	shell := dialPairs(p, "", "", notHTTP)
	for _, pr := range shell {
		if pr.Proto == "http" {
			t.Fatal("notHTTP filter leaked http")
		}
	}
	if len(shell) != 8 {
		t.Fatalf("shell pairs = %d, want 8", len(shell))
	}
	// Pinned protocol: one proto per address, plus the proxy-denied wsn
	// fallback on the domain address.
	pinned := dialPairs(p, "ws", "", nil)
	if len(pinned) != 3 || pinned[0].Proto != "ws" || pinned[1].Proto != "ws" ||
		pinned[2].Proto != "wsn" || !pinned[2].onlyAfterProxyDenied || pinned[2].Addr != p.Host {
		t.Fatalf("pinned pairs = %v, want ws/ws + domain wsn fallback", pinned)
	}
	// Address pin reorders the groups but keeps both (chosen × protos,
	// then other × protos) — the other address is the next group.
	one := dialPairs(p, "", "domain", nil)
	if len(one) != 10 {
		t.Fatalf("addr-pinned pairs = %d, want 10", len(one))
	}
	if one[0].Addr != "h.example.com" || one[6].Addr != "10.0.0.1" {
		t.Fatalf("addr-pinned order = %+v…, want domain group first", one[0])
	}
}

// (c) a single-pair walk disables failover entirely — one call, ever —
// and surfaces the raw cause (not ErrUnreachable).
func TestWithFailoverPinnedSingleProtocol(t *testing.T) {
	pairs := []dialPair{{Addr: "h", Proto: "http"}}
	var calls int
	raw := errors.New("i/o timeout")
	fn := func(context.Context, vault.Profile, string) error {
		calls++
		return raw
	}
	_, err := withFailover(context.Background(), vault.Profile{}, pairs, nil, fn)
	if err != raw {
		t.Fatalf("err = %v, want raw cause", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

// (c2) each attempt pins Connect so the dialer uses only the pair's address.
func TestWithFailoverPinsConnect(t *testing.T) {
	p := vault.Profile{Host: "h.example.com", IP: "10.0.0.1"}
	pairs := []dialPair{{Addr: "h.example.com", Proto: "tcp"}, {Addr: "10.0.0.1", Proto: "tcp"}}
	var gotConnect []string
	fn := func(_ context.Context, p2 vault.Profile, _ string) error {
		gotConnect = append(gotConnect, p2.Connect)
		if p2.Connect == "domain" {
			return errors.New("dead")
		}
		return nil
	}
	if _, err := withFailover(context.Background(), p, pairs, nil, fn); err != nil {
		t.Fatalf("withFailover: %v", err)
	}
	if len(gotConnect) != 2 || gotConnect[0] != "domain" || gotConnect[1] != "ip" {
		t.Fatalf("Connect pins = %v, want [domain ip]", gotConnect)
	}
}

// (d) identity errors are definitive: no further pair is attempted.
func TestWithFailoverIdentityIsDefinitive(t *testing.T) {
	pairs := []dialPair{{Addr: "h", Proto: "tcp"}, {Addr: "h", Proto: "ws"}}
	var calls int
	idErr := errors.Join(ErrServerIdentity, errors.New("x509: certificate signed by unknown authority"))
	fn := func(context.Context, vault.Profile, string) error {
		calls++
		return idErr
	}
	_, err := withFailover(context.Background(), vault.Profile{}, pairs, nil, fn)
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
// server-wide, so no other pair can help.
func TestWithFailoverBusyIsDefinitive(t *testing.T) {
	pairs := []dialPair{{Addr: "h", Proto: "tcp"}, {Addr: "h", Proto: "ws"}}
	var calls int
	fn := func(context.Context, vault.Profile, string) error {
		calls++
		return ErrServerBusy
	}
	_, err := withFailover(context.Background(), vault.Profile{}, pairs, nil, fn)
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
	sleepFn = func(context.Context, time.Duration) bool { return true }

	var calls int
	protoFns = map[string]runFn{}
	for _, e := range []struct{ name, cause string }{
		{"tcp", "tcp dead"},
		{"ws", "ws dead"},
		{"grpc", "grpc dead"},
		{"wsn", "wsn dead"},
		{"http", "http dead"},
	} {
		e := e
		protoFns[e.name] = func(context.Context, vault.Profile, []byte, string, string, io.Writer) (int, bool, error) {
			calls++
			return 0, false, errors.New(e.cause)
		}
	}
	p := vault.Profile{Host: "h.example.com", IP: "10.0.0.1"}
	code, err := retryRun(context.Background(), RunOptions{Profile: p, Verifier: []byte("v"), Cmd: "echo x", Stdout: io.Discard})
	if !errors.Is(err, ErrUnreachable) || !strings.Contains(err.Error(), "http dead") {
		t.Fatalf("err = %v, want ErrUnreachable wrapping http dead (last in order)", err)
	}
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if want := maxRunAttempts * 10; calls != want { // 5 protos × 2 addrs
		t.Fatalf("calls = %d, want %d", calls, want)
	}
}

// (f2) context cancellation aborts retryRun immediately (Ctrl+C path).
func TestRetryRunCancelled(t *testing.T) {
	oldFns, oldSleep := protoFns, sleepFn
	t.Cleanup(func() { protoFns, sleepFn = oldFns, oldSleep })
	sleepFn = func(context.Context, time.Duration) bool { return true }

	protoFns = map[string]runFn{}
	protoFns["tcp"] = func(context.Context, vault.Profile, []byte, string, string, io.Writer) (int, bool, error) {
		return 0, false, errors.New("dead")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := vault.Profile{Host: "h.example.com"}
	code, err := retryRun(ctx, RunOptions{Profile: p, Verifier: []byte("v"), Cmd: "echo x", Stdout: io.Discard})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if code != 130 {
		t.Fatalf("code = %d, want 130", code)
	}
}

// TestExitCode pins the CLI exit-class map used by vpsctl.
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
		{context.Canceled, 130},
		{errors.New("boom"), 1},
	} {
		if got := ExitCode(tc.err); got != tc.code {
			t.Errorf("ExitCode(%v) = %d, want %d", tc.err, got, tc.code)
		}
	}
}

// (g) a remembered successful pair is attempted first on the next walk
// (per-profile stickiness), and profiles without an ID never store.
func TestWithFailoverSticksToLastGood(t *testing.T) {
	p := vault.Profile{ID: t.Name()}
	lastGood.Delete(p.ID)
	t.Cleanup(func() { lastGood.Delete(p.ID) })
	pairs := []dialPair{{Addr: "h", Proto: "tcp"}, {Addr: "h", Proto: "ws"}}

	run := func() (string, []string, error) {
		var order []string
		proto, err := withFailover(context.Background(), p, pairs, nil,
			func(_ context.Context, _ vault.Profile, pr string) error {
				order = append(order, pr)
				if pr == "tcp" {
					return errors.New("dead")
				}
				return nil
			})
		return proto, order, err
	}
	if proto, order, err := run(); err != nil || proto != "ws" {
		t.Fatalf("run1: proto=%q err=%v, want ws/nil", proto, err)
	} else if len(order) != 2 || order[0] != "tcp" {
		t.Fatalf("run1 order = %v, want [tcp ws] (no memory yet)", order)
	}
	if _, order, err := run(); err != nil {
		t.Fatalf("run2: %v", err)
	} else if len(order) != 1 || order[0] != "ws" {
		t.Fatalf("run2 order = %v, want [ws] alone (sticky — no wasted tcp attempt)", order)
	}
	// Empty ID: no promotion, canonical order untouched.
	if out := promoteLastGood(vault.Profile{}, pairs); out[0].Proto != "tcp" {
		t.Fatalf("empty ID promoted to %v", out)
	}
}

// Reverse-proxy profiles skip tcp on the domain group — an HTTP(S) front
// cannot carry raw tcp — while pinned tcp and the IP group keep it. The
// domain group leads with wsn (audit M-1): a TLS-terminating front can
// read the TLS-carried transports, but not the end-to-end Noise stream.
func TestDialPairsReverseProxySkipsDomainTCP(t *testing.T) {
	p := vault.Profile{Host: "h.example.com", IP: "10.0.0.1", ReverseProxy: true}
	got := dialPairs(p, "", "", nil)
	if len(got) != 9 { // 10 − domain tcp
		t.Fatalf("len = %d, want 9", len(got))
	}
	if got[0].Addr != "h.example.com" || got[0].Proto != "wsn" {
		t.Fatalf("pairs[0] = %+v, want {h.example.com wsn}", got[0])
	}
	// Unpinned domain leg order: wsn first, then the TLS fallbacks.
	var domain []string
	for _, pr := range got {
		if pr.Addr == "h.example.com" {
			domain = append(domain, pr.Proto)
		}
	}
	wantDomain := []string{"wsn", "ws", "grpc", "http"}
	if len(domain) != len(wantDomain) {
		t.Fatalf("domain order = %v, want %v", domain, wantDomain)
	}
	for i := range wantDomain {
		if domain[i] != wantDomain[i] {
			t.Fatalf("domain order = %v, want %v", domain, wantDomain)
		}
	}
	for _, pr := range got {
		if pr.Addr == "h.example.com" && pr.Proto == "tcp" {
			t.Fatal("domain tcp leaked into the walk")
		}
	}
	// IP leg keeps the canonical ladder — pinned-CA TLS, no front.
	if got[4].Addr != "10.0.0.1" || got[4].Proto != "tcp" {
		t.Fatalf("pairs[4] = %+v, want IP group start with tcp", got[4])
	}
	// Pinned tcp still walks both addresses — the user asked for it.
	if pinned := dialPairs(p, "tcp", "", nil); len(pinned) != 2 {
		t.Fatalf("pinned pairs = %v, want 2 tcp pairs", pinned)
	}
	// Pinned ws keeps its ladder plus the proxy-denied wsn fallback.
	if pinned := dialPairs(p, "ws", "", nil); len(pinned) != 3 || pinned[0].Proto != "ws" {
		t.Fatalf("pinned ws pairs = %v", pinned)
	}
	// Domain-only reverse proxy: tcp is the only tcp path — keep it.
	solo := dialPairs(vault.Profile{Host: "h.example.com", ReverseProxy: true}, "", "", nil)
	var kept bool
	for _, pr := range solo {
		if pr.Proto == "tcp" {
			kept = true
		}
	}
	if !kept {
		t.Fatal("domain-only reverse proxy lost tcp entirely")
	}
}

// Enroll-mandated Protocol is STRICT: only that transport walks, and the
// proxy-denied wsn appendix (a CLI-pin escape) never applies to it. A
// CLI-sourced pin (DialProto set) keeps the appendix.
func TestDialPairsEnrollProtocolStrict(t *testing.T) {
	p := vault.Profile{Host: "h.example.com", IP: "10.0.0.1", ReverseProxy: true, Protocol: "wsn"}
	got := dialPairs(p, "", "", nil)
	if len(got) != 2 {
		t.Fatalf("wsn-mandated pairs = %v, want one per address", got)
	}
	for _, pr := range got {
		if pr.Proto != "wsn" {
			t.Fatalf("wsn mandate leaked %q: %+v", pr.Proto, got)
		}
	}
	// Enroll-mandated ws on a proxied domain: NO wsn appendix, whether
	// the pin arrives as the empty-arg fallback or via PinnedProto()
	// (the dialFor/transfer call shape).
	p.Protocol = "ws"
	for _, pinned := range []string{"", p.PinnedProto()} {
		got = dialPairs(p, pinned, "", nil)
		if len(got) != 2 {
			t.Fatalf("ws-mandated pairs (pinned arg %q) = %v, want 2 ws pairs, no appendix", pinned, got)
		}
		for _, pr := range got {
			if pr.Proto != "ws" || pr.onlyAfterProxyDenied {
				t.Fatalf("ws mandate leaked %+v", got)
			}
		}
	}
	// CLI-sourced ws (DialProto set): the proxy-denied wsn appendix on
	// the proxied domain leg is preserved.
	p.DialProto = "ws"
	got = dialPairs(p, p.PinnedProto(), "", nil)
	if len(got) != 3 || got[1].Proto != "wsn" || !got[1].onlyAfterProxyDenied || got[1].Addr != p.Host {
		t.Fatalf("CLI ws pairs = %v, want ws@domain + wsn appendix + ws@ip", got)
	}
	// CLI override beats the mandate: DialProto tcp over a wsn profile
	// walks only tcp.
	p.Protocol = "wsn"
	p.DialProto = "tcp"
	got = dialPairs(p, p.PinnedProto(), "", nil)
	if len(got) != 2 || got[0].Proto != "tcp" {
		t.Fatalf("CLI tcp override pairs = %v, want 2 tcp pairs", got)
	}
}

func TestIsProxyDenied(t *testing.T) {
	if !isProxyDenied(status.Error(codes.PermissionDenied, "nope")) {
		t.Error("gRPC PermissionDenied should count as a proxy denial")
	}
	for _, s := range []string{"websocket: bad handshake: got 403", "unexpected status code 403", "403 Forbidden"} {
		if !isProxyDenied(errors.New(s)) {
			t.Errorf("%q should count as a proxy denial", s)
		}
	}
	for _, s := range []string{"", "connection refused", "unexpected status 500"} {
		if isProxyDenied(errors.New(s)) {
			t.Errorf("%q should not count as a proxy denial", s)
		}
	}
}

// Audit M-1: wsnFirst reorders only, and a TLS-carried domain pair is not
// promoted over the wsn-first default on a reverse-proxy profile.
func TestWsnFirstAndPromotionGuard(t *testing.T) {
	in := []string{"tcp", "ws", "grpc", "wsn", "http"}
	got := wsnFirst(in)
	want := []string{"wsn", "tcp", "ws", "grpc", "http"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("wsnFirst = %v, want %v", got, want)
		}
	}
	if out := wsnFirst([]string{"tcp", "ws"}); len(out) != 2 || out[0] != "tcp" {
		t.Fatalf("wsnFirst without wsn = %v", out)
	}

	p := vault.Profile{ID: "m1", Host: "h.example.com", IP: "10.0.0.1", ReverseProxy: true}
	pairs := dialPairs(p, "", "", notHTTP)
	defer lastGood.Delete(p.ID)
	// A remembered ws (TLS-carried) domain success is NOT promoted: it
	// would re-route every later command through the front.
	lastGood.Store(p.ID, dialPair{Addr: p.Host, Proto: "ws"})
	if out := promoteLastGood(p, pairs); out[0].Proto != "wsn" || out[0].Addr != p.Host {
		t.Fatalf("TLS domain pair promoted to %+v, want wsn-first kept", out[0])
	}
	// A wsn domain success IS promoted.
	lastGood.Store(p.ID, dialPair{Addr: p.Host, Proto: "wsn"})
	if out := promoteLastGood(p, pairs); out[0].Proto != "wsn" || out[0].Addr != p.Host {
		t.Fatalf("wsn pair not promoted: %+v", out[0])
	}
	// The IP leg is unaffected: pinned-CA TLS carries no front.
	lastGood.Store(p.ID, dialPair{Addr: p.IP, Proto: "tcp"})
	if out := promoteLastGood(p, pairs); out[0].Proto != "tcp" || out[0].Addr != p.IP {
		t.Fatalf("IP pair not promoted: %+v", out[0])
	}
}
