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

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// RunInterruptedError: an Ack was received, then the connection failed —
// the command was (or may have been) executed, so it is never retried
// (spec §6.3/§7, exit 5).
type RunInterruptedError struct {
	cause error
}

func (e *RunInterruptedError) Error() string { return "connection lost (command was executed)" }

// ExitCode is the CLI exit class for an interrupted run (spec §7).
func (e *RunInterruptedError) ExitCode() int { return 5 }

func (e *RunInterruptedError) Unwrap() error { return e.cause }

// newInterrupted wraps the wire-level cause without changing the stable
// message.
func newInterrupted(cause error) *RunInterruptedError {
	return &RunInterruptedError{cause: cause}
}

const (
	// maxRunAttempts bounds retryRun: one full failover walk per attempt,
	// Backoff between attempts (spec §6.3 ladder 1s→30s).
	maxRunAttempts = 7
	// maxShellAttempts caps shellLoop reconnects (spec §6.3: max 10).
	maxShellAttempts = 10
	// idleWindow: reconnect only while a keystroke landed in the last
	// 10 minutes (spec §6.3) — a walk-away session stops authenticating.
	idleWindow = 10 * time.Minute
)

// sleepFn is the retry/reconnect clock — ctx-aware; false means the wait
// was cut short (context cancelled). Tests inject a no-op instead of real
// sleeping (plan T16: "clock injected").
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

// dialFn opens one stream connection for a protocol (spec §6.3 registry).
type dialFn func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error)

// protoDials maps every stream protocol to its dialer. Tests swap entries
// to inject dead/live transports without sockets (plan T16); http is not
// here — it is one-shot (no stream), handled by protoFns.
var protoDials = map[string]dialFn{
	"tcp":  Dial,
	"ws":   func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) { return DialWS(ctx, p) },
	"grpc": func(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) { return DialGRPC(ctx, p) },
	"wsn":  DialWSN,
	"udp":  DialUDP,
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
		// Bound challenge+ack; cleared before the long-lived stdout stream.
		if nc, ok := conn.(net.Conn); ok {
			_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
		}
		fw := protocol.NewFrameWriter(conn)
		if err := doChallenge(conn, fw, verifier); err != nil {
			return 0, false, err
		}
		if err := fw.JSON(protocol.TypeHello, protocol.Hello{
			Session: "run", OpID: opID, Ts: time.Now().Unix(), Cmd: cmd, Term: termEnv(),
		}); err != nil {
			return 0, false, err
		}
		if err := awaitAck(conn); err != nil {
			return 0, false, err
		}
		if nc, ok := conn.(net.Conn); ok {
			_ = nc.SetDeadline(time.Time{})
		}
		code, err := consumeRunFrames(conn, stdout)
		return code, true, err
	}
}

// protoFns maps every protocol — including one-shot http — to its runner.
// Tests swap entries to inject dead/live transports (plan T16).
var protoFns = map[string]runFn{
	"tcp":  streamRunner(protoDials["tcp"]),
	"ws":   streamRunner(protoDials["ws"]),
	"grpc": streamRunner(protoDials["grpc"]),
	"wsn":  streamRunner(protoDials["wsn"]),
	"udp":  streamRunner(protoDials["udp"]),
	"http": func(ctx context.Context, p vault.Profile, verifier []byte, opID, cmd string, stdout io.Writer) (int, bool, error) {
		return runHTTPOp(ctx, p, verifier, opID, cmd, stdout)
	},
}

// retryRun executes cmd with one op_id shared across every attempt and
// protocol (server dedup makes cross-protocol retries safe, spec §5.9),
// retrying only while no TypeAck was received. After an Ack any failure
// ends the run with exit class 5 (spec §6.3, never re-executed).
func retryRun(ctx context.Context, p vault.Profile, verifier []byte, cmd string,
	stdout io.Writer, pinned string,
	onNotice func(proto string, cause error, next string),
	onAttempt func(n int)) (int, error) {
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
		c, acked, err := rf(ctx, p, verifier, op, cmd, stdout)
		if acked {
			anyAcked = true
		}
		if err == nil {
			code = c
		}
		return err
	}
	var last error
	pairs := dialPairs(p, pinned, "", nil)
	for attempt := 0; attempt < maxRunAttempts; attempt++ {
		if attempt > 0 && !sleepFn(ctx, Backoff(attempt-1)) {
			return ExitCode(ctx.Err()), ctx.Err()
		}
		if onAttempt != nil {
			onAttempt(attempt + 1)
		}
		_, err := withFailover(ctx, p, pairs, onNotice, fn)
		if err == nil {
			return code, nil
		}
		if errors.Is(err, context.Canceled) {
			return ExitCode(err), err
		}
		if anyAcked {
			// Ack seen somewhere in this attempt: never re-run (spec §6.3)
			var ri *RunInterruptedError
			if errors.As(err, &ri) {
				return ri.ExitCode(), ri
			}
			return 5, err
		}
		if isDefinitive(err) {
			return ExitCode(err), err
		}
		// Pinned to a dead UDP port: DialUDP already retransmitted 5×
		// internally — re-walking the single-protocol ladder is pointless.
		if pinned != "" && errors.Is(err, ErrUDPHandshake) {
			return ExitCode(err), err
		}
		last = err
	}
	return ExitCode(last), last
}

// ShellHooks are shellLoop's extension points: pinned transport, the
// keystroke clock that gates reconnects, the TUI's reconnect notice, an
// optional renderer for retry notices (spec §6.3), and an optional tee
// that receives the same filtered stream written to stdout (the TUI's
// transcript recorder).
type ShellHooks struct {
	Pinned      string
	LastInput   func() time.Time
	OnReconnect func(attempt int)
	Notice      func(msg string)
	Tee         io.Writer
}

// isFatal stops shellLoop without retrying: identity failures and the
// server-wide busy slot (spec §6.3).
func isFatal(err error) bool {
	return errors.Is(err, ErrServerIdentity) || errors.Is(err, ErrServerBusy)
}

// notHTTP is the shell/transfer protocol filter — http is one-shot, no PTY.
func notHTTP(proto string) bool { return proto != "http" }

// shellLoop runs the interactive shell with failover per connection and
// reconnect across connections: Backoff between attempts, at most
// maxShellAttempts, and only while a local keystroke landed within
// idleWindow (spec §6.3). Identity/busy stop immediately; Ctrl+C or a
// cancelled context aborts the reconnect loop.
func shellLoop(ctx context.Context, p vault.Profile, verifier []byte, hooks ShellHooks) (int, error) {
	pairs := dialPairs(p, hooks.Pinned, "", notHTTP)
	// Where remote output lands: stdout, teed to the caller's recorder
	// when set (TUI handover keeps session history).
	var out io.Writer = os.Stdout
	if hooks.Tee != nil {
		out = io.MultiWriter(os.Stdout, hooks.Tee)
	}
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
	for attempt := 0; ; attempt++ {
		conn, err := openShell(ctx, p, verifier, pairs, hooks.Notice)
		if err == nil {
			if attempt > 0 && hooks.OnReconnect != nil {
				hooks.OnReconnect(attempt)
			}
			// done stops this connection's stdin consumer before a
			// reconnect's new pump starts — no two consumers racing.
			done := make(chan struct{})
			code, perr := runShellPumps(conn, stdinCh, done, onLocal, out)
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
			return 2, fmt.Errorf("cannot reach %s:%d (%w)", p.DialHost(), dialPort(p, p.DialHost()), err)
		}
		if time.Since(lastInput()) > idleWindow {
			return 2, err // walk-away: stop authenticating (spec §6.3)
		}
		delay := Backoff(attempt)
		if hooks.Notice != nil {
			hooks.Notice(fmt.Sprintf("cannot reach %s:%d (%v); retrying in %s",
				p.DialHost(), dialPort(p, p.DialHost()), err, delay))
		}
		if !backoffWait(ctx, delay, stdinCh) {
			return ExitCode(context.Canceled), context.Canceled
		}
	}
}

// openShell dials + authenticates one new shell session through the
// failover walk; on success the caller owns conn.
func openShell(ctx context.Context, p vault.Profile, verifier []byte, pairs []dialPair,
	onNotice func(msg string)) (io.ReadWriteCloser, error) {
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
		fw := protocol.NewFrameWriter(c)
		// Bound challenge+ack; cleared before the interactive shell.
		if nc, ok := c.(net.Conn); ok {
			_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
		}
		if err := doChallenge(c, fw, verifier); err != nil {
			_ = c.Close()
			return err
		}
		op, err := freshOpID()
		if err != nil {
			_ = c.Close()
			return err
		}
		cols, rows := 80, 24
		if wdt, hgt, err := term.GetSize(int(os.Stdin.Fd())); err == nil && wdt > 0 && hgt > 0 {
			cols, rows = wdt, hgt
		}
		if err := fw.JSON(protocol.TypeHello, protocol.Hello{
			Session: "shell", OpID: op, Ts: time.Now().Unix(), Cols: cols, Rows: rows,
			Term: termEnv(),
		}); err != nil {
			_ = c.Close()
			return err
		}
		if err := awaitAck(c); err != nil {
			_ = c.Close()
			return err
		}
		if nc, ok := c.(net.Conn); ok {
			_ = nc.SetDeadline(time.Time{})
		}
		conn = c
		return nil
	})
	if err != nil {
		return nil, err
	}
	return conn, nil
}
