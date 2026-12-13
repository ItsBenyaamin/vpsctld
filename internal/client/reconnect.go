package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/term"

	"vpscontroller/internal/hardening"
	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// RunInterruptedError: an Ack was received, then the connection failed —
// the command was (or may have been) executed, so it is never retried
// (/, exit 5).
type RunInterruptedError struct {
	cause error
}

func (e *RunInterruptedError) Error() string { return "connection lost (command was executed)" }

// ExitCode is the CLI exit class for an interrupted run.
func (e *RunInterruptedError) ExitCode() int { return 5 }

func (e *RunInterruptedError) Unwrap() error { return e.cause }

// newInterrupted wraps the wire-level cause without changing the stable
// message.
func newInterrupted(cause error) *RunInterruptedError {
	return &RunInterruptedError{cause: cause}
}

const (
	// maxRunAttempts bounds retryRun: one full failover walk per attempt,
	// backoff between attempts (ladder 1s→30s).
	maxRunAttempts = 7
	// maxShellAttempts caps shellLoop reconnects (max 10).
	maxShellAttempts = 10
	// idleWindow: reconnect only while a keystroke landed in the last
	// 10 minutes — a walk-away session stops authenticating.
	idleWindow = 10 * time.Minute
)

// sleepFn is the retry/reconnect clock — ctx-aware; false means the wait
// was cut short (context cancelled). Tests inject a no-op instead of real
// sleeping ("clock injected").
var sleepFn = sleepCtx

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// backoffWait sleeps delay, aborting early on context cancellation (Ctrl+C
// during backoff is SIGINT — the terminal is cooked between connections).
// It deliberately does NOT drain the stdin pump: bytes typed mid-backoff
// must survive for the next live session's consumer.
func backoffWait(ctx context.Context, d time.Duration, _ <-chan []byte) bool {
	return sleepFn(ctx, d)
}

// dialFn opens one stream connection for a protocol (registry).
type dialFn func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error)

// protoDials maps every stream protocol to its dialer. Tests swap entries
// to inject dead/live transports without sockets; http is not
// here — it is one-shot (no stream), handled by protoFns.
// wrapDial upgrades every dialed connection to a hardening.Conn. The wrapper
// is byte-transparent until the session switches it on, which happens only
// when the server advertised hardened framing in its Ack — so an unmodified
// server keeps the legacy wire unchanged.
func wrapDial(d dialFn) dialFn {
	return func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
		c, err := d(ctx, p)
		if err != nil {
			return nil, err
		}
		return hardening.Wrap(c), nil
	}
}

var protoDials = map[string]dialFn{
	"tcp":  wrapDial(Dial),
	"ws":   wrapDial(func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) { return DialWS(ctx, p) }),
	"grpc": wrapDial(func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) { return DialGRPC(ctx, p) }),
	"wsn":  wrapDial(DialWSN),
}

// runFn executes one full run over one protocol: acked reports whether a
// TypeAck was received — retryRun only retries when it is false.
type runFn func(ctx context.Context, p vault.Profile, verifier []byte, opID, cmd string, stdout io.Writer) (code int, acked bool, err error)

// streamRunner adapts a stream dialer into a runFn: dial → challenge →
// Hello{run} → Ack → stream stdout.
func streamRunner(dial dialFn) runFn {
	return func(ctx context.Context, p vault.Profile, verifier []byte, opID, cmd string, stdout io.Writer) (int, bool, error) {
		conn, err := dial(ctx, p)
		if err != nil {
			return 0, false, err
		}
		defer func() { _ = conn.Close() }()
		// opID is pinned by the caller: one op_id spans every attempt and
		// protocol so the server dedups re-execution.
		s, err := openSession(conn, verifier, protocol.Hello{
			Session: "run", OpID: opID, Cmd: cmd, Term: termEnv(),
		})
		if err != nil {
			return 0, false, err
		}
		s.Clear()
		code, err := consumeRunFrames(conn, stdout)
		return code, true, err
	}
}

// protoFns maps every protocol — including one-shot http — to its runner.
// Tests swap entries to inject dead/live transports.
var protoFns = func() map[string]runFn {
	m := make(map[string]runFn, len(protoDials)+1)
	for name, dial := range protoDials {
		m[name] = streamRunner(dial)
	}
	m["http"] = func(ctx context.Context, p vault.Profile, verifier []byte, opID, cmd string, stdout io.Writer) (int, bool, error) {
		return runHTTPOp(ctx, p, verifier, opID, cmd, stdout)
	}
	return m
}()

// RunOptions is one command attempt: the target profile and verifier,
// the remote command, its stdout sink, and the failover controls.
type RunOptions struct {
	Profile  vault.Profile
	Verifier []byte
	Cmd      string
	Stdout   io.Writer
	Pinned   string
	Notice   func(proto string, cause error, next string)
	attempt  func(n int)
}

// retryRun executes o.Cmd with one op_id shared across every attempt and
// protocol (server dedup makes cross-protocol retries safe),
// retrying only while no TypeAck was received. After an Ack any failure
// ends the run with exit class 5 (never re-executed).
func retryRun(ctx context.Context, o RunOptions) (int, error) {
	op, err := freshOpID()
	if err != nil {
		return 1, err
	}
	var code int
	var anyAcked bool
	fn := func(ctx context.Context, p vault.Profile, proto string) error {
		rf, ok := protoFns[proto]
		if !ok {
			return errUnsupported(proto)
		}
		c, acked, err := rf(ctx, p, o.Verifier, op, o.Cmd, o.Stdout)
		if acked {
			anyAcked = true
		}
		if err == nil {
			code = c
		}
		return err
	}
	var last error
	// Effective pin: explicit Pinned (CLI/TUI) wins, else the profile's
	// PinnedProto (DialProto, then the enroll-mandated Protocol). Passing
	// pinned (not raw o.Pinned) keeps dialPairs' source check accurate.
	pinned := o.Pinned
	if pinned == "" {
		pinned = o.Profile.PinnedProto()
	}
	pairs := dialPairs(o.Profile, pinned, "", nil)
	for attempt := 0; attempt < maxRunAttempts; attempt++ {
		if attempt > 0 && !sleepFn(ctx, backoff(attempt-1)) {
			return ExitCode(ctx.Err()), ctx.Err()
		}
		if o.attempt != nil {
			o.attempt(attempt + 1)
		}
		_, err := withFailover(ctx, o.Profile, pairs, o.Notice, fn)
		if err == nil {
			return code, nil
		}
		if errors.Is(err, context.Canceled) {
			return ExitCode(err), err
		}
		if anyAcked {
			// Ack seen somewhere in this attempt: never re-run
			var ri *RunInterruptedError
			if errors.As(err, &ri) {
				return ri.ExitCode(), ri
			}
			return 5, err
		}
		if isDefinitive(err) {
			return ExitCode(err), err
		}
		// A pin disables the ladder: a dead address cannot recover by
		// re-walking the same transport for 60 s.
		var opErr *net.OpError
		if pinned != "" && errors.As(err, &opErr) {
			return 2, fmt.Errorf("%w: %w", ErrUnreachable, err)
		}
		last = err
	}
	return ExitCode(last), last
}

// isFatal stops shellLoop without retrying: identity failures, the
// server-wide busy slot, and every authentication/authorization outcome
// The auth class matters because a rejected challenge, a
// revoked device or a closed enrollment window is identical on every
// transport and on every reconnect — burning all maxShellAttempts (and
// one challenge round-trip each) only delays the message the user needs.
func isFatal(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrServerIdentity) || errors.Is(err, ErrServerBusy) ||
		errors.Is(err, ErrAuthRejected) || errors.Is(err, ErrNotAuthorized) ||
		errors.Is(err, ErrEnrollmentClosed)
}

// notHTTP is the shell/transfer protocol filter — http is one-shot, no PTY.
func notHTTP(proto string) bool { return proto != "http" }

// shellLoop runs the interactive shell with failover per connection and
// reconnect across connections: backoff between attempts, at most
// maxShellAttempts, and only while a local keystroke landed within
// idleWindow. Identity/busy stop immediately; Ctrl+C or a
// cancelled context aborts the reconnect loop.
func shellLoop(ctx context.Context, p vault.Profile, verifier []byte, hooks ShellHooks) (int, error) {
	// Effective pin as in retryRun: hooks.Pinned (CLI/TUI explicit) wins,
	// else p.PinnedProto() (DialProto, then enroll-mandated Protocol).
	pinned := hooks.Pinned
	if pinned == "" {
		pinned = p.PinnedProto()
	}
	pairs := dialPairs(p, pinned, "", notHTTP)
	// Keystroke clock: updated by the pumps; tests inject hooks.LastInput.
	var lastLocal atomic.Int64
	lastLocal.Store(time.Now().UnixNano())
	lastInput := func() time.Time { return time.Unix(0, lastLocal.Load()) }
	if hooks.LastInput != nil {
		lastInput = hooks.LastInput
	}
	onLocal := func() { lastLocal.Store(time.Now().UnixNano()) }
	// One stdin producer for the whole session — survives reconnects so a
	// new pump never races the old one for os.Stdin bytes. stopStdin runs
	// when the loop ends: the TUI re-reads stdin after a handover, and a
	// leftover pump would steal its keys.
	stdinCh, stopStdin := startStdinPump(onLocal)
	defer stopStdin()
	// One shared dispatch source for every reconnect: a consumer leaked
	// by the 2s join bound in runShellTimed is generation-fenced and can
	// no longer steal bytes from the next connection (shell.go).
	stdinSrc := newStdinSource(stdinCh)
	// shellID is generated once for this shell and repeated on every
	// reconnect attempt: the server parks the PTY under it when a
	// transport dies, so the reconnect reattaches the same shell —
	// running command, state, and buffered output included. (A fresh
	// shell from the sidebar gets a new id and starts normally.)
	shellID, idErr := freshOpID()
	if idErr != nil {
		shellID = ""
	}
	for attempt := 0; ; attempt++ {
		conn, err := openShell(ctx, p, verifier, pairs, hooks.Notice, shellID)
		if err == nil {
			if attempt > 0 && hooks.OnReconnect != nil {
				hooks.OnReconnect(attempt)
			}
			// done stops this connection's stdin consumer before a
			// reconnect's new pump starts — no two consumers racing.
			done := make(chan struct{})
			code, perr := runShellPumpsSrc(conn, stdinSrc, done, onLocal, os.Stdout, hooks.Tee, hooks.Palette)
			close(done)
			// Close our end now: a leaked-open conn keeps the server's
			// session slot busy until GC, blocking the next shell.
			_ = conn.Close()
			if perr == nil {
				return code, nil
			}
			if errors.Is(perr, errDetach) {
				// Ctrl+] — the connection is closed on purpose; the
				// server SIGHUPs the remote shell. Never reconnect.
				return 0, nil
			}
			err = perr // transport loss from a live shell → reconnect path
		}
		if isFatal(err) {
			return ExitCode(err), err
		}
		if errors.Is(err, context.Canceled) {
			return ExitCode(err), err
		}
		if attempt+1 >= maxShellAttempts {
			return 2, fmt.Errorf("cannot reach %s:%d (%w)", p.DialHost(), dialHostLeg(p).Port, err)
		}
		if time.Since(lastInput()) > idleWindow {
			return 2, err // walk-away: stop authenticating
		}
		delay := backoff(attempt)
		if hooks.Notice != nil {
			hooks.Notice(fmt.Sprintf("cannot reach %s:%d (%v); retrying in %s", p.DialHost(), dialHostLeg(p).Port, err, delay))
		}
		if !backoffWait(ctx, delay, stdinCh) {
			return ExitCode(context.Canceled), context.Canceled
		}
	}
}

// openShell dials + authenticates one new shell session through the
// failover walk; on success the caller owns conn. shellID ties every
// reconnect of the same shell together so the server can reattach the PTY
// it parked when the previous transport died.
func openShell(ctx context.Context, p vault.Profile, verifier []byte, pairs []dialPair,
	onNotice func(msg string), shellID string) (io.ReadWriteCloser, error) {
	notice := func(proto string, cause error, next string) {
		if onNotice != nil {
			onNotice(NoticeMessage(proto, cause, next))
		}
	}
	var conn io.ReadWriteCloser
	_, err := withFailover(ctx, p, pairs, notice, func(ctx context.Context, p vault.Profile, proto string) error {
		dial, ok := protoDials[proto]
		if !ok {
			return errUnsupported(proto)
		}
		c, err := dial(ctx, p)
		if err != nil {
			return err
		}
		cols, rows := 80, 24
		if wdt, hgt, err := term.GetSize(int(os.Stdin.Fd())); err == nil && wdt > 0 && hgt > 0 {
			cols, rows = wdt, hgt
		}
		s, err := openSession(c, verifier, protocol.Hello{Session: "shell", Cols: cols, Rows: rows, Term: termEnv(), ShellID: shellID})
		if err != nil {
			_ = c.Close()
			return err
		}
		s.Clear()
		conn = c
		return nil
	})
	if err != nil {
		return nil, err
	}
	return conn, nil
}
