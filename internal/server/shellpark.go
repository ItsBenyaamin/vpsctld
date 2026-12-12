package server

import (
	"errors"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"
)

// Parked shells: a transport that dies — a silent blackhole on the
// path, a NAT that forgets the flow, a proxy that stops forwarding — used to
// take the PTY with it, so the reconnect lost both the shell and whatever was
// running in it. Instead the daemon parks the PTY for shellParkTTL: the child
// keeps running, its output is buffered up to shellParkBuffer, and a reconnect
// presenting the same Hello.ShellID reattaches to it. Only an explicit
// TypeDetach (Ctrl+]), an exited shell, or the TTL ends the tree, so detaching
// still behaves exactly like closing an ssh connection.
var shellParkTTL = 120 * time.Second

const (
	// shellParkBuffer caps the PTY output buffered for a parked shell. Past it
	// the oldest frames go: a runaway program must not grow the daemon's heap
	// while nobody is listening.
	shellParkBuffer = 256 << 10
	// shellParkMax caps concurrently parked shells. Each one is a live root
	// shell, so the count is small and the TTL is short.
	shellParkMax = 4
	// shellEvictGrace bounds how long an admitted reconnect waits for the
	// stale attachment to park itself. Past it the reconnect walks the normal
	// busy path instead of hanging.
	shellEvictGrace = 3 * time.Second
)

// shellSink routes a shell's PTY output to the attached transport, or buffers
// it while the shell is parked. The PTY pump and the replay drainer both
// write, so wmu serialises them and mu guards the routing state. flushing
// holds new output in the buffer until the parked backlog has gone out: a
// reattached client must see the old frames before the new ones, and a client
// that briefly stops reading must not stall the drainer's ordering.
type shellSink struct {
	wmu sync.Mutex // serialises writes to the transport; taken before mu

	mu       sync.Mutex
	fw       *frameWriter
	entry    *opEntry
	buf      [][]byte // encoded Stdout frames, oldest first
	size     int
	drops    int
	flushing bool
	// gen identifies the current attachment. A flush from a previous
	// attachment may still be blocked writing to the old transport when a
	// reconnect attaches the next one; it must not detach that new
	// transport when its own write finally fails.
	gen uint64
}

func newShellSink() *shellSink { return &shellSink{} }

// bufferLocked appends a frame to the bounded backlog, dropping the oldest
// frames past the cap. At least one frame is always kept, even when a single
// chunk exceeds the cap.
func (s *shellSink) bufferLocked(frame []byte) {
	s.buf = append(s.buf, frame)
	s.size += len(frame)
	for s.size > shellParkBuffer && len(s.buf) > 1 {
		s.size -= len(s.buf[0])
		s.drops += len(s.buf[0])
		s.buf = s.buf[1:]
	}
}

// write delivers one encoded frame: straight to the transport while attached,
// into the bounded buffer while parked. A transport write error detaches the
// sink instead of failing: the PTY must keep being drained (a full PTY would
// freeze the shell) and the output produced after the link died is what a
// reconnect replays. A frame that partially reached the dead transport
// before erroring is dropped with that transport (detach bumps gen and
// past-deadlines it) — replaying it whole would duplicate its prefix; see
// the N3 handling in flush.
func (s *shellSink) write(frame []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.Lock()
	if s.fw == nil || s.flushing {
		s.bufferLocked(frame)
		s.mu.Unlock()
		return nil
	}
	fw, entry := s.fw, s.entry
	s.mu.Unlock()
	if err := fw.raw(frame); err != nil {
		s.detach()
		return nil
	}
	if entry != nil {
		entry.record(frame)
	}
	return nil
}

// attach binds the sink to a connection. The backlog is drained by flush,
// which the caller runs off the session goroutine: replaying to a client that
// stopped reading must not wedge the session's select. The returned generation
// scopes that flush to this attachment.
func (s *shellSink) attach(fw *frameWriter, entry *opEntry) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fw, s.entry = fw, entry
	s.flushing = true
	s.gen++
	return s.gen
}

// flush writes the parked backlog in order, then switches to direct writes.
// New output that arrives mid-drain joins the backlog (write sees flushing)
// and goes out in the next batch, so ordering is preserved without blocking
// the PTY pump. The frames go out raw: the previous connection's op cache is
// not this session's, and replay is not owed here — the client reattaches to a
// live shell, not to a finished operation. A flush whose attachment has since
// been replaced (a second reconnect) stops without touching the new one.
func (s *shellSink) flush(gen uint64) {
	for {
		s.wmu.Lock()
		s.mu.Lock()
		if s.gen != gen {
			s.mu.Unlock()
			s.wmu.Unlock()
			return
		}
		if len(s.buf) == 0 {
			s.flushing = false
			s.mu.Unlock()
			s.wmu.Unlock()
			return
		}
		batch := s.buf
		drops := s.drops
		s.buf, s.size, s.drops = nil, 0, 0
		fw, entry := s.fw, s.entry
		s.mu.Unlock()
		if drops > 0 {
			log.Printf("parked shell: dropped %d bytes of the oldest output", drops)
		}
		// requeue puts the not-yet-written tail of batch back at the head
		// of the backlog: a flush interrupted by detach/write error
		// used to silently drop the frames it had already dequeued.
		requeue := func(from int) {
			if from >= len(batch) {
				return
			}
			rest := append([][]byte(nil), batch[from:]...)
			n := 0
			for _, f := range rest {
				n += len(f)
			}
			s.mu.Lock()
			s.buf = append(rest, s.buf...)
			s.size += n
			s.mu.Unlock()
		}
		var werr error
		for i, f := range batch {
			// a detach/reattach bumps gen — stop before writing to
			// the stale transport again. detach also past-deadlines the
			// old conn, so a write already blocked in fw.raw errors out
			// promptly instead of holding wmu (and the PTY pump) forever.
			s.mu.Lock()
			stale := s.gen != gen
			s.mu.Unlock()
			if stale {
				requeue(i)
				werr = errFlushStale
				break
			}
			// rawN reports how much of the frame reached the wire
			// before any error. Replaying a partially-written frame
			// whole on the next attachment would duplicate its prefix
			// (in the parked backlog's own terms) and poison the old
			// stream's framing — the prefix is already gone. So:
			//   n == 0: nothing went out — requeue whole.
			//   0 < n < len(f): DROP this frame (counted in drops, so
			//                    the loss is logged on the next flush),
			//                    requeue only the frames after it. The
			//                    werr path below then detaches (gen
			//                    bump + past-deadline), stopping this
			//                    flush; the next attachment starts on a
			//                    clean frame boundary, missing only this
			//                    frame's bytes. No error reaches the
			//                    client here — the attachment that got
			//                    the partial prefix is the dead transport
			//                    being detached either way, and the shell
			//                    surfaces the loss on its next operation
			//                    via that detach, not via a frame.
			//   n >= len(f): the frame is fully on the wire despite
			//                    the error — record it, never requeue
			//                    (requeue would duplicate it).
			// This holds for both writer kinds: an in-memory buffer
			// (respConn) never partial-returns, so it lands in the
			// n==0/n==len arms; a TCP conn can partial-write and error.
			var n int
			if n, werr = fw.rawN(f); werr != nil {
				switch {
				case n == 0:
					requeue(i)
				case n < len(f):
					s.mu.Lock()
					s.drops += len(f)
					s.mu.Unlock()
					log.Printf("parked shell: dropped partially-written %d-byte frame (%d bytes reached the dead transport)", len(f), n)
					requeue(i + 1)
				default:
					if entry != nil {
						entry.record(f)
					}
					requeue(i + 1)
				}
				break
			}
			if entry != nil {
				entry.record(f)
			}
		}
		s.wmu.Unlock()
		if werr != nil {
			if werr == errFlushStale {
				return
			}
			// The transport died again: keep buffering for the next
			// reattach. Stale flushes leave the current attachment alone.
			s.mu.Lock()
			current := s.gen == gen
			s.mu.Unlock()
			if current {
				s.detach()
			}
			return
		}
	}
}

var errFlushStale = errors.New("shell flush superseded by a newer attachment")

// detach stops routing to the transport; output is buffered from here on.
// it also (a) bumps the generation so a flush still running for the old
// attachment stops at its next per-frame check instead of writing into the
// new attachment's stream, and (b) past-deadlines the old transport's write
// side (frameWriter.boundWrite(0) → SetWriteDeadline(now) where supported)
// so a flush blocked in fw.raw against a client that stopped reading errors
// promptly and releases wmu — without it the PTY pump stays wedged behind
// the parked flush until the transport's own timeouts fire.
func (s *shellSink) detach() {
	s.mu.Lock()
	old := s.fw
	s.fw, s.entry = nil, nil
	s.gen++
	s.mu.Unlock()
	if old != nil && !old.boundWriteNow() {
		log.Printf("parked shell: transport has no write-deadline support; a blocked flush relies on transport timeouts to exit")
	}
}

// shellProc owns one PTY child. Exactly one goroutine may signal the process
// group and reap the child, and the whole sequence runs under mu: a signal
// sent after Wait freed the pid would land on whatever process owns it now.
type shellProc struct {
	cmd  *exec.Cmd
	ptmx *os.File

	mu      sync.Mutex
	reaping bool
	code    int
	done    chan struct{}
}

func newShellProc(cmd *exec.Cmd, ptmx *os.File) *shellProc {
	return &shellProc{cmd: cmd, ptmx: ptmx, done: make(chan struct{})}
}

// finish signals the group down (kill) or only reaps it, then returns the exit
// code. Both the session and the park reaper call it; the first caller does
// the work and the others wait for it, so the pid is never signalled twice.
func (p *shellProc) finish(kill bool, pump <-chan struct{}) int {
	p.mu.Lock()
	if !p.reaping {
		p.reaping = true
		if kill {
			shutdownProcessGroup(p.cmd, pump)
		}
		p.code = exitCodeFromWait(p.cmd.Wait())
		close(p.done)
	}
	p.mu.Unlock()
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.code
}

// exitWithin bounds the wait for an exit code: a stuck tree must not hold the
// session (or the slot) past the shutdown grace, which is why the fallback is
// the same 137 an ssh-like kill reports.
func exitWithin(p *shellProc, kill bool, pump <-chan struct{}) int {
	done := make(chan int, 1)
	go func() { done <- p.finish(kill, pump) }()
	select {
	case code := <-done:
		return code
	case <-time.After(processShutdownGrace):
		return 137
	}
}

// shellRun is one live PTY with its output sink. It outlives a single
// transport: while parked the Core owns it and the pump keeps draining the PTY
// into the sink's buffer.
type shellRun struct {
	id   string
	proc *shellProc
	sink *shellSink
	pump <-chan struct{}
}

// parkedShell is a run whose transport is gone, plus its reaper.
type parkedShell struct {
	run    *shellRun
	reapAt time.Time
	timer  *time.Timer
}

// shellAttach is the live attachment of one run. It exists so a reconnect that
// arrives before the daemon noticed the old transport died can evict the stale
// attachment (and get the parked PTY) instead of being refused as "server
// busy" — the client detects a blackhole faster than the liveness window.
type shellAttach struct {
	evict     chan struct{}
	done      chan struct{}
	evictOnce sync.Once
	doneOnce  sync.Once
}

// shellRegistry holds parked runs and live attachments, keyed by ShellID.
type shellRegistry struct {
	mu       sync.Mutex
	parked   map[string]*parkedShell
	attached map[string]*shellAttach
}

// takeParkedShell removes and returns the run parked under id, if any.
func (c *Core) takeParkedShell(id string) *shellRun {
	if id == "" {
		return nil
	}
	c.shells.mu.Lock()
	ps, ok := c.shells.parked[id]
	if ok {
		delete(c.shells.parked, id)
	}
	c.shells.mu.Unlock()
	if !ok {
		return nil
	}
	ps.timer.Stop()
	return ps.run
}

// parkShell hands a run whose transport died to the registry. It reports false
// when the run cannot be resumed (no stable ShellID) — the caller kills it.
func (c *Core) parkShell(run *shellRun) bool {
	if run.id == "" {
		return false
	}
	run.sink.detach()
	// Read the window once: the reaper runs on a timer goroutine, and the
	// value is a test-visible variable.
	ttl := shellParkTTL
	c.shells.mu.Lock()
	if c.shells.parked == nil {
		c.shells.parked = make(map[string]*parkedShell, shellParkMax)
	}
	// A parked shell is a courtesy, not a promise: when the registry is full
	// the oldest one is torn down.
	for len(c.shells.parked) >= shellParkMax {
		var oldestID string
		var oldest *parkedShell
		for id, ps := range c.shells.parked {
			if oldest == nil || ps.reapAt.Before(oldest.reapAt) {
				oldestID, oldest = id, ps
			}
		}
		delete(c.shells.parked, oldestID)
		oldest.timer.Stop()
		go c.killRun(oldest.run)
	}
	ps := &parkedShell{run: run, reapAt: time.Now().Add(ttl)}
	ps.timer = time.AfterFunc(ttl, func() { c.expireParked(run, ttl) })
	c.shells.parked[run.id] = ps
	c.shells.mu.Unlock()
	log.Printf("shell parked for up to %s (id=%s)", ttl, run.id)
	// A shell that exits on its own while parked must not sit in the registry
	// for the whole TTL, and its zombie must be reaped.
	go func() {
		<-run.pump
		if c.forgetParked(run) {
			exitWithin(run.proc, false, run.pump)
			_ = run.proc.ptmx.Close()
		}
	}()
	return true
}

// forgetParked drops run from the registry when it is still the entry for its
// ShellID, reporting whether it did. Safe to call for a run that was already
// taken or reaped.
func (c *Core) forgetParked(run *shellRun) bool {
	c.shells.mu.Lock()
	ps, ok := c.shells.parked[run.id]
	if ok && ps.run == run {
		delete(c.shells.parked, run.id)
	} else {
		ok = false
	}
	c.shells.mu.Unlock()
	if ok {
		ps.timer.Stop()
	}
	return ok
}

// expireParked is the TTL reaper: the parked shell is killed instead of being
// resumed, exactly as a lost connection used to.
func (c *Core) expireParked(run *shellRun, ttl time.Duration) {
	c.shells.mu.Lock()
	ps, ok := c.shells.parked[run.id]
	if !ok || ps.run != run {
		c.shells.mu.Unlock()
		return
	}
	delete(c.shells.parked, run.id)
	c.shells.mu.Unlock()
	log.Printf("parked shell expired after %s (id=%s) — tearing down", ttl, run.id)
	c.killRun(run)
}

// killRun signals the tree down and reaps the child.
func (c *Core) killRun(run *shellRun) {
	run.sink.detach() // stop any flush still writing to the dead transport
	exitWithin(run.proc, true, run.pump)
	_ = run.proc.ptmx.Close()
}

// noteAttached registers the session handler now owning id. A shell without a
// stable ShellID still gets a record (nothing can evict it by name, and its
// channels simply never fire) so the session's select has something to wait
// on.
func (c *Core) noteAttached(id string) *shellAttach {
	a := &shellAttach{evict: make(chan struct{}), done: make(chan struct{})}
	if id == "" {
		return a
	}
	c.shells.mu.Lock()
	if c.shells.attached == nil {
		c.shells.attached = make(map[string]*shellAttach, shellParkMax)
	}
	c.shells.attached[id] = a
	c.shells.mu.Unlock()
	return a
}

// releaseAttached retires an attachment and wakes anyone waiting on it.
func (c *Core) releaseAttached(id string, a *shellAttach) {
	if a == nil {
		return
	}
	c.shells.mu.Lock()
	if c.shells.attached[id] == a {
		delete(c.shells.attached, id)
	}
	c.shells.mu.Unlock()
	a.doneOnce.Do(func() { close(a.done) })
}

// evictShell asks the live attachment of id to park its PTY and waits for it,
// so a reconnect's session slot is free before that reconnect is admitted.
func (c *Core) evictShell(id string) {
	if id == "" {
		return
	}
	c.shells.mu.Lock()
	a := c.shells.attached[id]
	if a != nil {
		delete(c.shells.attached, id)
	}
	c.shells.mu.Unlock()
	if a == nil {
		return
	}
	a.evictOnce.Do(func() { close(a.evict) })
	select {
	case <-a.done:
	case <-time.After(shellEvictGrace):
	}
}

// shutdownParkedShells tears down every parked shell. Tests use it so a
// parked PTY never outlives the test that created it.
func (c *Core) shutdownParkedShells() {
	c.shells.mu.Lock()
	runs := make([]*shellRun, 0, len(c.shells.parked))
	for id, ps := range c.shells.parked {
		delete(c.shells.parked, id)
		ps.timer.Stop()
		runs = append(runs, ps.run)
	}
	c.shells.mu.Unlock()
	for _, run := range runs {
		c.killRun(run)
	}
}
