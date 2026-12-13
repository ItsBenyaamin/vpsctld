package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/muesli/cancelreader"
	"golang.org/x/term"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/shellpalette"
	"vpscontroller/internal/vault"
)

// detachByte (Ctrl+]) closes the connection and stops the loop: the
// server SIGHUPs the remote shell (kill-on-disconnect), exactly like
// closing an ssh connection — the caller returns to its prompt.
const detachByte = 0x1d

// paletteByte is Ctrl+P: intercepted only when a palette config is set, so
// the CLI shell keeps passing it through to the remote.
const paletteByte = 0x10

// errDetach surfaces a Ctrl+] detach up through the pumps. shellLoop
// treats it as a clean stop — never a reconnect.
var errDetach = errors.New("detached")

// shellTiming is the client liveness pair. The remote answers each ping with
// a pong, so a live link is never silent for a whole readTimeout; a half-open
// transport (NAT/proxy drop, dead peer) turns into a normal "connection lost"
// and the reconnect path instead of blocking forever.
type shellTiming struct {
	pingEvery   time.Duration
	readTimeout time.Duration
}

// defaultShellTiming is production's pair; tests pass their own. The read
// deadline is deliberately tight: a link that is silently blackholed (a NAT
// that forgot the flow, an ISP dropping the 4-tuple, a dead proxy) delivers
// nothing in either direction and never errors, so the only way to notice is
// to expect a pong and give up quickly. The daemon parks the PTY for two
// minutes, so a fast reconnect resumes the same shell instead of losing it.
var defaultShellTiming = shellTiming{pingEvery: 2 * time.Second, readTimeout: 8 * time.Second}

// shellOutboundQueue bounds stdin chunks waiting for the socket. The writer
// goroutine is the only caller of FrameWriter.Write, so a blocked socket can
// never stop the stdin consumer from processing Ctrl+].
const shellOutboundQueue = 64

// detachSignalGrace bounds how long Ctrl+] waits for the TypeDetach frame to
// reach the wire. A healthy link flushes it immediately; a wedged one must
// not delay the local detach by more than this.
const detachSignalGrace = 300 * time.Millisecond

// ShellHooks are shellLoop's extension points: pinned transport (an
// explicit per-invocation pin; empty falls back to the profile's
// PinnedProto — DialProto, then the enroll-mandated Protocol), the
// keystroke clock that gates reconnects, the TUI's reconnect notice, an
// optional renderer for retry notices, an optional tee that
// receives the same filtered stream written to stdout (the TUI's
// live output sink), and an optional Ctrl+P command palette (set only
// by the TUI; a nil Palette leaves Ctrl+P for the remote, as ssh does).
type ShellHooks struct {
	Pinned      string
	LastInput   func() time.Time
	OnReconnect func(attempt int)
	Notice      func(msg string)
	Tee         io.Writer
	Palette     *shellpalette.Config
}

// Shell runs the interactive PTY session: auto-failover
// across protocols, reconnect with backoff (max 10 attempts, only while a
// keystroke landed in the last 10 minutes). A reconnect presents the same
// ShellID, so the daemon reattaches the PTY it parked when the old transport
// died; the remote shell and whatever it was running survive the blip.
// verifier is the pre-derived 32B passphrase key (no Argon2 per connection);
// hooks carries the pin, reconnect notice, and optional output tee (see
// ShellHooks).
func Shell(ctx context.Context, p vault.Profile, verifier []byte, hooks ShellHooks) (int, error) {
	if hooks.Notice == nil {
		msg := os.Stderr
		hooks.Notice = func(s string) { fmt.Fprintln(msg, s) }
	}
	return shellLoop(ctx, p, verifier, hooks)
}

// termEnv is the TERM the remote session runs with. It is deliberately not
// the local $TERM: modern terminals (xterm-ghostty, xterm-kitty) have no
// terminfo on a stock VPS, which silently breaks clear and readline's
// Ctrl+L. xterm-256color is installed everywhere and carries clear/colors.
func termEnv() string { return "xterm-256color" }

// startStdinPump reads os.Stdin once for the whole shell session (survives
// reconnects) and pushes chunks to the returned channel. The consumer side
// swaps per connection; the producer never restarts, so a reconnect's new
// pump never races the old one for bytes. onLocal fires per keystroke.
// The returned stop cancels a blocked read and any pending send: after the
// session ends the pump must let go of os.Stdin, or it races the TUI's
// input reader for the same fd and steals keys forever (the frozen-TUI
// bug).
func startStdinPump(onLocal func()) (<-chan []byte, func()) {
	ch := make(chan []byte, 32)
	stopCh := make(chan struct{})
	finished := make(chan struct{})
	// captured once: tests may swap os.Stdin after we start.
	var r io.Reader = os.Stdin
	var cancelRead func()
	if cr, err := cancelreader.NewReader(os.Stdin); err == nil {
		r = cr
		cancelRead = func() { _ = cr.Cancel() }
	}
	go func() {
		defer close(finished)
		defer close(ch)
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if onLocal != nil {
					onLocal()
				}
				data := make([]byte, n)
				copy(data, buf[:n])
				select {
				case ch <- data:
				case <-stopCh:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	stop := func() {
		close(stopCh)
		if cancelRead != nil {
			cancelRead()
		}
		// Bounded wait for the reader to let go of os.Stdin. The TUI
		// re-reads the same fd after a handover; a leftover reader steals
		// keys forever (the frozen-TUI bug). A read that cannot be cancelled
		// only delays the handover, it does not wedge it.
		select {
		case <-finished:
		case <-time.After(500 * time.Millisecond):
		}
	}
	return ch, stop
}

// stdinSource is the shared stdin dispatch state for one shell session
// (all reconnects of shellLoop). The producer (startStdinPump) feeds ch for
// the whole session; each connection's consumer claims a new generation.
// A consumer left behind by a join timeout (runShellTimed's 2s bound) must
// never steal bytes from the next connection's consumer: receives from ch
// are serialized by recvMu (at most one consumer blocked on ch at a time),
// every receive is generation-checked, and a chunk a stale consumer does
// receive is stashed in pushback for the current generation — in order,
// because the serialized receive means pushes happen in channel order and
// the current consumer drains pushback before touching ch again. The sole
// residual reorder window is a stale consumer parked inside the palette
// with un-consumed pending bytes while the new consumer receives a fresh
// chunk first; those pending bytes are still stashed (never lost) on the
// stale consumer's next key read, just possibly after a newer chunk.
type stdinSource struct {
	ch <-chan []byte

	recvMu sync.Mutex // serializes receives from ch across generations

	mu       sync.Mutex
	gen      uint64
	pushback [][]byte // chunks received by stale consumers, in order
}

func newStdinSource(ch <-chan []byte) *stdinSource { return &stdinSource{ch: ch} }

// claim starts a new consumer generation, poisoning every older one.
func (s *stdinSource) claim() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	return s.gen
}

func (s *stdinSource) current(gen uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return gen == s.gen
}

func (s *stdinSource) stash(data []byte) {
	s.mu.Lock()
	s.pushback = append(s.pushback, data)
	s.mu.Unlock()
}

func (s *stdinSource) popPushback(gen uint64) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.gen || len(s.pushback) == 0 {
		return nil, false
	}
	data := s.pushback[0]
	s.pushback = s.pushback[1:]
	return data, true
}

// recv returns the next chunk for generation gen, or ok=false when done
// closes, ch closes, or gen has been superseded (a chunk received in that
// race is stashed for the current generation, never dropped or delivered
// to the stale caller).
func (s *stdinSource) recv(gen uint64, done <-chan struct{}) ([]byte, bool) {
	if data, ok := s.popPushback(gen); ok {
		return data, true
	}
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	if data, ok := s.popPushback(gen); ok {
		return data, true
	}
	if !s.current(gen) {
		return nil, false // superseded before receiving: touch nothing
	}
	select {
	case <-done:
		return nil, false
	case data, ok := <-s.ch:
		if !ok {
			return nil, false
		}
		if !s.current(gen) {
			s.stash(data)
			return nil, false
		}
		return data, true
	}
}

// recvTimeout is recv with an idle timeout (the palette's Esc detection).
func (s *stdinSource) recvTimeout(gen uint64, done <-chan struct{}, d time.Duration) ([]byte, bool) {
	if data, ok := s.popPushback(gen); ok {
		return data, true
	}
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	if data, ok := s.popPushback(gen); ok {
		return data, true
	}
	if !s.current(gen) {
		return nil, false
	}
	select {
	case <-done:
		return nil, false
	case data, ok := <-s.ch:
		if !ok {
			return nil, false
		}
		if !s.current(gen) {
			s.stash(data)
			return nil, false
		}
		return data, true
	case <-time.After(d):
		return nil, false
	}
}

// stdinKeys adapts one generation of a stdinSource to shellpalette.Keys.
// It never reads ahead, so leftover bytes can be forwarded after the
// palette. done (may be nil) aborts a blocked Next when the connection
// ends: without it a palette open at disconnect time would park the stdin
// goroutine in Next forever and the pump goroutines could never be
// joined. If this generation is superseded mid-palette, unconsumed pending
// bytes are stashed back into the source for the live consumer.
type stdinKeys struct {
	src     *stdinSource
	gen     uint64
	done    <-chan struct{}
	pending []byte
}

func (k *stdinKeys) stalePending() bool {
	if k.src.current(k.gen) {
		return false
	}
	if len(k.pending) > 0 {
		k.src.stash(append([]byte(nil), k.pending...))
		k.pending = nil
	}
	return true
}

func (k *stdinKeys) Next() (byte, error) {
	for len(k.pending) == 0 {
		data, ok := k.src.recv(k.gen, k.done)
		if !ok {
			return 0, io.EOF
		}
		k.pending = data
	}
	if k.stalePending() {
		return 0, io.EOF
	}
	b := k.pending[0]
	k.pending = k.pending[1:]
	return b, nil
}

func (k *stdinKeys) NextTimeout(d time.Duration) (byte, bool) {
	if len(k.pending) == 0 {
		data, ok := k.src.recvTimeout(k.gen, k.done, d)
		if !ok {
			return 0, false
		}
		k.pending = data
	}
	if k.stalePending() {
		return 0, false
	}
	b := k.pending[0]
	k.pending = k.pending[1:]
	return b, true
}

// winchC returns the SIGWINCH source. Tests swap it for a fake channel.
var winchC = func() chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	return ch
}

// termSize reads the terminal size — a seam for tests.
var termSize = term.GetSize

// paletteWriter is where the Ctrl+P palette draws (stdout in real use).
var paletteWriter io.Writer = os.Stdout

// watchResize forwards terminal resizes to the remote PTY (ssh parity):
// every SIGWINCH → a TypeResize frame with the current size. FrameWriter
// serializes against the stdin consumer's writes. Stops on done.
func watchResize(sig chan os.Signal, fw *protocol.FrameWriter, fd int, done <-chan struct{}) {
	// Registered via signal.Notify in winchC: stop delivery on exit or
	// every reconnect leaks a SIGWINCH registration. A no-op for
	// caller-supplied fake channels.
	defer signal.Stop(sig)
	for {
		select {
		case <-done:
			return
		case <-sig:
			cols, rows, err := termSize(fd)
			if err != nil || cols <= 0 || rows <= 0 {
				continue
			}
			_ = fw.JSON(protocol.TypeResize, protocol.Resize{Cols: cols, Rows: rows})
		}
	}
}

// readDeadliner is the read-side half of net.Conn the stream transports
// implement. Transports without deadlines (a plain io.ReadWriteCloser) simply
// keep the old blocking behavior.
type readDeadliner interface{ SetReadDeadline(time.Time) error }

// runShellPumps runs one live shell connection with production liveness
// timings.
func runShellPumps(rw io.ReadWriteCloser, stdinCh <-chan []byte, done <-chan struct{}, onLocal func(), out io.Writer, tee io.Writer, palette *shellpalette.Config) (int, error) {
	return runShellTimed(rw, stdinCh, done, onLocal, out, tee, palette, defaultShellTiming)
}

// runShellPumpsSrc is runShellPumps over a shared stdinSource (shellLoop's
// reconnects): generations + pushback guarantee a consumer leaked by a
// join timeout can never steal the next connection's bytes.
func runShellPumpsSrc(rw io.ReadWriteCloser, src *stdinSource, done <-chan struct{}, onLocal func(), out io.Writer, tee io.Writer, palette *shellpalette.Config) (int, error) {
	return runShellTimedSrc(rw, src, done, onLocal, out, tee, palette, defaultShellTiming)
}

// runShellTimed is runShellPumps with explicit liveness timings — raw mode,
// the stdin consumer (Ctrl+] detach, Ctrl+P palette), the resize watcher, and
// the filtered output loop. stdinCh is the long-lived pump from shellLoop;
// done is closed by the caller when this connection ends so the consumers stop
// before a reconnect's new pump starts (no two consumers racing for the same
// bytes). onLocal (nil-safe) fires on every local keystroke — shellLoop's
// idle-detach clock. out is where remote output lands (nil =
// os.Stdout); tee additionally receives the same bytes (the TUI's live
// output sink) even while the palette owns the screen; palette nil leaves Ctrl+P
// alone for the remote.
func runShellTimed(rw io.ReadWriteCloser, stdinCh <-chan []byte, done <-chan struct{}, onLocal func(), out io.Writer, tee io.Writer, palette *shellpalette.Config, timing shellTiming) (int, error) {
	return runShellTimedSrc(rw, newStdinSource(stdinCh), done, onLocal, out, tee, palette, timing)
}

func runShellTimedSrc(rw io.ReadWriteCloser, src *stdinSource, done <-chan struct{}, onLocal func(), out io.Writer, tee io.Writer, palette *shellpalette.Config, timing shellTiming) (int, error) {
	// Claim a new stdin generation up front: any consumer leaked by a
	// previous connection's join timeout is stale from here on and can
	// only stash bytes for us (see stdinSource).
	gen := src.claim()
	fw := protocol.NewFrameWriter(rw)
	if out == nil {
		out = os.Stdout
	}
	// Raw mode only when stdin really is a TTY — piped stdin (e2e, tests)
	// skips it. Everything is passthrough in raw mode: ctrl+c is the byte
	// 0x03 to the remote PTY (its SIGINT), never a local action — exactly
	// like ssh.
	if fd := os.Stdin.Fd(); term.IsTerminal(int(fd)) {
		old, err := term.MakeRaw(int(fd))
		if err == nil {
			defer func() { _ = term.Restore(int(fd), old) }()
		}
	}

	// detached closes before the conn so the read loop can tell a Ctrl+]
	// detach from a transport loss.
	detached := make(chan struct{})

	// stopCh is closed by the cleanup defer on every return path; the pump
	// goroutines below select on it (and are joined via wg) so none of them
	// outlives this connection — a palette blocked in stdinKeys.Next, a
	// writer parked on a full socket, a resize watcher. The caller closes
	// done only AFTER we return, so cleanup cannot rely on done: the
	// watcher translates an external done into a conn close (unblocking
	// the main read loop), and cleanup then closes stopCh to release the
	// rest. Closing rw in cleanup unblocks a writer stuck in fw.Write.
	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	defer func() {
		close(stopCh)
		_ = rw.Close()
		joined := make(chan struct{})
		go func() { wg.Wait(); close(joined) }()
		select {
		case <-joined:
		case <-time.After(2 * time.Second): // a transport ignoring Close must not wedge the return
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-done:
			_ = rw.Close()
		case <-stopCh:
		}
	}()
	// NOTE residual leak on join timeout (bounded, bytes-safe): a pump
	// blocked in a transport Write that ignores Close (the outbound
	// writer / pinger inside fw.Write, one goroutine each) and the wg
	// waiter spawned by the cleanup defer can outlive this return.
	// They hold no stdin: the stdin consumer is generation-fenced
	// (stdinSource), so a leaked consumer can at worst stash one chunk
	// for the live generation — it can never steal or drop a byte. If no
	// byte ever arrives a leaked consumer simply stays parked.

	// The only path to the connection's write side. The stdin consumer below
	// only enqueues, so Ctrl+] is still processed while a write is stuck
	// behind a full socket buffer (the freeze that made detach impossible).
	// Bounded: when the remote stops reading, excess local input is dropped
	// instead of growing without bound.
	outbound := make(chan []byte, shellOutboundQueue)
	enqueue := func(p []byte) {
		if len(p) == 0 {
			return
		}
		select {
		case outbound <- p:
		default: // transport not keeping up — drop rather than stall detach
		}
	}
	// detachReq asks the writer to put TypeDetach on the wire; detachSent
	// closes once it is written. A proxy in front of the daemon may keep its
	// backend connection open after our close, so this explicit frame is what
	// frees the server-side session immediately. One goroutine owns both
	// stdin and detach (two consumers of outbound would reorder keystrokes).
	detachReq := make(chan struct{}, 1)
	detachSent := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(detachSent)
		for {
			// Detach wins over queued input: it must not wait behind a paste.
			select {
			case <-stopCh:
				return
			case <-detachReq:
				_ = fw.Write(protocol.TypeDetach, nil)
				return
			default:
			}
			select {
			case <-stopCh:
				return
			case <-detachReq:
				_ = fw.Write(protocol.TypeDetach, nil)
				return
			case p := <-outbound:
				if err := fw.Write(protocol.TypeStdin, p); err != nil {
					return
				}
			}
		}
	}()

	// Liveness: pings keep the server's idle watchdog fed and let the server
	// notice a client that vanished behind a proxy (a transport read there
	// never errors). The first ping is immediate so the server arms its
	// watchdog right away; the per-read deadline below turns a silent
	// half-open transport into a normal reconnect instead of an eternal block.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := fw.Write(protocol.TypePing, nil); err != nil {
			return
		}
		t := time.NewTicker(timing.pingEvery)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				if err := fw.Write(protocol.TypePing, nil); err != nil {
					return
				}
			}
		}
	}()

	// stdin consumer: local input → Stdin frames; Ctrl+] detaches and
	// Ctrl+P opens the command palette (when the TUI configured one). The
	// palette reads keys from the same channel, so no second reader ever
	// touches os.Stdin. Stops on done (connection over) — the producer keeps
	// running for the next connection.
	var paletteActive atomic.Bool
	wg.Add(1)
	go func() {
		defer wg.Done()
		keys := &stdinKeys{src: src, gen: gen, done: stopCh}
		for {
			// Generation-fenced receive (stdinSource): a stale consumer
			// stashes rather than steals, and stopCh still aborts a
			// blocked receive. Superseded/closed/done all end the loop.
			data, ok := src.recv(gen, stopCh)
			if !ok {
				return
			}
			stop := false
			for i, b := range data {
				if b == detachByte {
					// Tell the server explicitly, bounded: a wedged
					// socket must never delay the detach itself.
					select {
					case detachReq <- struct{}{}:
					default:
					}
					select {
					case <-detachSent:
					case <-time.After(detachSignalGrace):
					}
					// Detach is independent of the outbound queue: close
					// the connection now (a stuck writer then errors out)
					// and let the read loop report errDetach.
					close(detached)
					_ = rw.Close()
					return
				}
				if palette == nil || b != paletteByte {
					continue
				}
				enqueue(data[:i])
				keys.pending = append([]byte(nil), data[i+1:]...)
				paletteActive.Store(true)
				line, ok := shellpalette.Run(palette, keys, paletteWriter)
				paletteActive.Store(false)
				if ok && line != "" {
					enqueue([]byte(line + "\n"))
				}
				enqueue(keys.pending)
				keys.pending = nil
				stop = true
				break
			}
			if stop {
				continue
			}
			enqueue(data)
		}
	}()

	// ssh parity: window resizes reach the remote PTY mid-session.
	if fd := os.Stdin.Fd(); term.IsTerminal(int(fd)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			watchResize(winchC(), fw, int(fd), stopCh)
		}()
	}

	// main loop: remote output → filtered stdout; Exit/Error → done. This
	// is a live PTY: OSC (clipboard/title/hyperlink) is still stripped on
	// every path, but DEC private-mode CSI toggles pass
	// through — full-screen programs (vim, less, tmux) cannot work without
	// them. The residual risk (a hostile server reconfiguring terminal
	// modes during an interactive session) is documented in osc52.go and
	// audit.md M-2.
	filter := newPTYFilter()
	for {
		if rd, ok := rw.(readDeadliner); ok {
			_ = rd.SetReadDeadline(time.Now().Add(timing.readTimeout))
		}
		typ, payload, err := protocol.ReadFrame(rw)
		if err != nil {
			select {
			case <-detached:
				return 0, errDetach
			default:
			}
			return 0, errors.New("connection lost")
		}
		switch typ {
		case protocol.TypeStdout:
			filtered := filter.filter(payload)
			// The palette owns the screen while it is open; remote output
			// still reaches the output tee.
			if !paletteActive.Load() {
				if _, err := out.Write(filtered); err != nil {
					return 0, err
				}
			}
			if tee != nil {
				if _, err := tee.Write(filtered); err != nil {
					return 0, err
				}
			}
		case protocol.TypeExit:
			var e protocol.ExitMsg
			if err := json.Unmarshal(payload, &e); err != nil {
				return 0, err
			}
			return e.Code, nil
		case protocol.TypeError:
			return 0, mapWireError(payload)
		}
	}
}
