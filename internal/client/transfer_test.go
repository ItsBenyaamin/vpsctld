package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// errConn is a transport that opens fine but fails on the first read — what
// a Cloudflare-fronted gRPC stream looks like: DialGRPC succeeds (the stream
// object exists) and the edge's 403 HTML arrives as a PermissionDenied
// status only when the challenge frame is read.
type errConn struct{ err error }

func (c errConn) Read([]byte) (int, error)    { return 0, c.err }
func (c errConn) Write(p []byte) (int, error) { return len(p), nil }
func (c errConn) Close() error                { return nil }

// A pinned-grpc transfer whose stream is refused by the edge must fail over
// to the wsn fallback — the failure happens during authentication, i.e.
// INSIDE the walk (the old dialFor closed the walk before the first read).
func TestTransferSessionFailsOverAfterProxyDenial(t *testing.T) {
	old := protoDials
	t.Cleanup(func() { protoDials = old })
	protoDials = map[string]dialFn{
		"grpc": func(context.Context, vault.Profile) (io.ReadWriteCloser, error) {
			return errConn{err: status.Error(codes.PermissionDenied,
				`unexpected HTTP status code received from server: 403 (Forbidden); cloudflare`)}, nil
		},
		"wsn": pipeDialer(func(srv net.Conn, _ int) {
			defer srv.Close()
			scriptHandshake(t, srv)
			if err := protocol.WriteJSON(srv, protocol.TypeAck, protocol.Ack{}); err != nil {
				t.Errorf("ack: %v", err)
				return
			}
			_, _ = io.Copy(io.Discard, srv)
		}),
	}
	p := vault.Profile{
		Host: "vps.example.com", IP: "203.0.113.7",
		ReverseProxy: true, DialProto: "grpc",
	}
	var notices []string
	opts := TransferOptions{Notice: func(proto string, cause error, next string) {
		notices = append(notices, NoticeMessage(proto, cause, next))
	}}
	rw, _, stop, err := openTransferSession(context.Background(), p, []byte("verifier"),
		protocol.Hello{Session: "put"}, opts)
	if err != nil {
		t.Fatalf("openTransferSession: %v", err)
	}
	defer rw.Close()
	defer stop()
	if len(notices) == 0 {
		t.Fatal("no failover notice for the refused grpc stream")
	}
	if !strings.Contains(notices[0], "grpc unreachable") || !strings.Contains(notices[0], "trying wsn") {
		t.Fatalf("notice = %q, want grpc → wsn failover", notices[0])
	}
}

// (i) server-supplied download filenames are confined: anything that could
// escape a download directory is rejected before it is ever joined.
func TestSanitizeDownloadName(t *testing.T) {
	for _, name := range []string{
		"",
		".",
		"..",
		"../../.ssh/authorized_keys",
		"/etc/passwd",
		"sub/dir/file",
		`sub\file`,
	} {
		if got, err := sanitizeDownloadName(name); err == nil {
			t.Errorf("sanitizeDownloadName(%q) = %q, want error", name, got)
		}
	}
	if got, err := sanitizeDownloadName("notes.txt"); err != nil || got != "notes.txt" {
		t.Errorf("sanitizeDownloadName(notes.txt) = %q, %v", got, err)
	}
}

// A download whose local prefix no longer matches the remote file must not
// poison the destination: the bad copy is discarded on the hash failure, so
// the retry starts from zero. Before the fix the partial file survived, every
// later attempt re-acked offset == size, the server streamed nothing, and
// sha256 mismatched forever until the user deleted the file by hand.
func TestGetDiscardsCorruptPartialSoRetrySucceeds(t *testing.T) {
	remote := bytes.Repeat([]byte("vpsctl-get-payload!"), 128)
	sum := sha256.Sum256(remote)
	sha := hex.EncodeToString(sum[:])

	old := protoDials
	t.Cleanup(func() { protoDials = old })
	protoDials = map[string]dialFn{
		"tcp": pipeDialer(func(srv net.Conn, _ int) {
			defer srv.Close()
			scriptHandshake(t, srv)
			if err := protocol.WriteJSON(srv, protocol.TypeAck, protocol.Ack{}); err != nil {
				t.Errorf("ack: %v", err)
				return
			}
			if err := protocol.WriteJSON(srv, protocol.TypeFileOffer, protocol.Offer{
				Name: "remote.bin", Size: int64(len(remote)), SHA256: sha,
			}); err != nil {
				t.Errorf("offer: %v", err)
				return
			}
			var ack protocol.FileAck
			if err := protocol.ReadJSON(srv, protocol.TypeFileAck, &ack); err != nil {
				t.Errorf("file ack: %v", err)
				return
			}
			if ack.Offset < 0 || ack.Offset > int64(len(remote)) {
				t.Errorf("ack offset = %d, want 0..%d", ack.Offset, len(remote))
				return
			}
			if err := protocol.WriteFrame(srv, protocol.TypeFileChunk,
				protocol.EncodeChunk(ack.Offset, remote[ack.Offset:])); err != nil {
				t.Errorf("chunk: %v", err)
				return
			}
			if err := protocol.WriteJSON(srv, protocol.TypeFileDone, protocol.FileDone{SHA256: sha}); err != nil {
				t.Errorf("done: %v", err)
			}
		}),
	}
	p := vault.Profile{Host: "vps.example.com", IP: "203.0.113.7"}

	dest := filepath.Join(t.TempDir(), "remote.bin")
	// A stale prefix: an earlier copy of a file that has since changed.
	if err := os.WriteFile(dest, bytes.Repeat([]byte{0xAA}, 512), 0o600); err != nil {
		t.Fatal(err)
	}

	err := Get(context.Background(), p, []byte("verifier"), "/var/log/remote.bin", dest, TransferOptions{})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("first get err = %v, want sha256 mismatch", err)
	}
	if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
		t.Fatalf("corrupt partial must be discarded, stat err = %v", serr)
	}

	// The retry must complete instead of re-hashing the same bad prefix.
	if err := Get(context.Background(), p, []byte("verifier"), "/var/log/remote.bin", dest, TransferOptions{}); err != nil {
		t.Fatalf("retry get: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, remote) {
		t.Fatalf("retried download = %d bytes, want %d", len(got), len(remote))
	}
}

// shrinkTransferTiming makes transfer timing test-fast: a stall is measured in
// milliseconds and retries do not really sleep.
func shrinkTransferTiming(t *testing.T) {
	t.Helper()
	oldStall, oldVerdict, oldAttempts := transferStall, transferVerdict, transferAttempts
	oldDelay, oldSleep := transferRetryDelay, sleepFn
	t.Cleanup(func() {
		transferStall, transferVerdict, transferAttempts = oldStall, oldVerdict, oldAttempts
		transferRetryDelay, sleepFn = oldDelay, oldSleep
	})
	transferStall = 200 * time.Millisecond
	transferVerdict = time.Second
	transferAttempts = 3
	transferRetryDelay = 0
	sleepFn = func(context.Context, time.Duration) bool { return true }
}

// A path that stops accepting bytes mid-upload used to park the client in a
// blocking Write for the kernel's whole retransmission window: the reported
// "upload works only half way and hangs". The write deadline must turn that
// into a stalled attempt, and the retry must resume from the server-acked
// .part offset instead of restarting the file.
func TestPutResumesAfterStalledWrite(t *testing.T) {
	shrinkTransferTiming(t)

	payload := bytes.Repeat([]byte("0123456789"), 20000) // 200000 B = 3 chunks + 3392
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	old := protoDials
	t.Cleanup(func() { protoDials = old })
	// Attempt 0 parks here after its first chunk, so the client's next Write
	// has no reader and must hit the deadline. Cleanup releases it.
	gate := make(chan struct{})
	t.Cleanup(func() { close(gate) })

	var (
		mu    sync.Mutex
		got   = make([]byte, len(payload))
		dials int
	)
	record := func(off int64, data []byte) {
		mu.Lock()
		copy(got[off:], data)
		mu.Unlock()
	}
	protoDials = map[string]dialFn{
		"tcp": pipeDialer(func(srv net.Conn, n int) {
			defer srv.Close()
			mu.Lock()
			dials++
			mu.Unlock()
			scriptHandshake(t, srv)
			if err := protocol.WriteJSON(srv, protocol.TypeAck, protocol.Ack{}); err != nil {
				t.Errorf("ack: %v", err)
				return
			}
			typ, fpayload, err := protocol.ReadFrame(srv)
			if err != nil || typ != protocol.TypeFileOffer {
				t.Errorf("offer frame = %#02x %v", typ, err)
				return
			}
			if n == 0 {
				if err := protocol.WriteJSON(srv, protocol.TypeFileAck, protocol.FileAck{Offset: 0}); err != nil {
					t.Errorf("file ack: %v", err)
					return
				}
				typ, fpayload, err = protocol.ReadFrame(srv)
				if err != nil || typ != protocol.TypeFileChunk {
					t.Errorf("first chunk = %#02x %v", typ, err)
					return
				}
				off, data, derr := protocol.DecodeChunk(fpayload)
				if derr != nil || off != 0 {
					t.Errorf("first chunk off = %d err = %v", off, derr)
					return
				}
				record(off, data)
				<-gate // stop reading: the client's next write stalls
				return
			}
			// Retry: ack the one chunk attempt 0 staged, then take the rest.
			if err := protocol.WriteJSON(srv, protocol.TypeFileAck, protocol.FileAck{Offset: protocol.FileChunkSize}); err != nil {
				t.Errorf("resume ack: %v", err)
				return
			}
			want := int64(protocol.FileChunkSize)
			for {
				typ, fpayload, err = protocol.ReadFrame(srv)
				if err != nil {
					t.Errorf("frame after resume: %v", err)
					return
				}
				if typ == protocol.TypeFileDone {
					var done protocol.FileDone
					if json.Unmarshal(fpayload, &done) != nil || done.SHA256 != wantSHA {
						t.Errorf("file done = %s, want %s", done.SHA256, wantSHA)
					}
					if err := protocol.WriteJSON(srv, protocol.TypeExit, protocol.ExitMsg{}); err != nil {
						t.Errorf("exit: %v", err)
					}
					return
				}
				if typ != protocol.TypeFileChunk {
					t.Errorf("unexpected frame %#02x after resume", typ)
					return
				}
				off, data, derr := protocol.DecodeChunk(fpayload)
				if derr != nil {
					t.Errorf("chunk decode: %v", derr)
					return
				}
				if off != want {
					t.Errorf("resumed chunk off = %d, want %d", off, want)
					return
				}
				record(off, data)
				want = off + int64(len(data))
			}
		}),
	}
	p := vault.Profile{Host: "vps.example.com", IP: "203.0.113.7"}
	local := filepath.Join(t.TempDir(), "src.bin")
	if err := os.WriteFile(local, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Put(context.Background(), p, []byte("verifier"), local, "/root/src.bin", TransferOptions{}); err != nil {
		t.Fatalf("put after stall: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if dials != 2 {
		t.Fatalf("dials = %d, want 2 (one stalled attempt + one resume)", dials)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("server assembled %d/%d bytes, content mismatch", len(got), len(payload))
	}
}

// The download side has the same failure mode: a server that stops streaming
// leaves the client blocked in Read. The deadline must abandon the attempt and
// the local partial file must be the resume state for the retry.
func TestGetResumesAfterStalledRead(t *testing.T) {
	shrinkTransferTiming(t)

	payload := bytes.Repeat([]byte("vpsctl-get-payload"), 10000) // 170000 B = 2 chunks + 38928
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])

	old := protoDials
	t.Cleanup(func() { protoDials = old })
	gate := make(chan struct{})
	t.Cleanup(func() { close(gate) })

	var (
		mu     sync.Mutex
		dials  int
		resume int64
	)
	protoDials = map[string]dialFn{
		"tcp": pipeDialer(func(srv net.Conn, n int) {
			defer srv.Close()
			mu.Lock()
			dials++
			mu.Unlock()
			scriptHandshake(t, srv)
			if err := protocol.WriteJSON(srv, protocol.TypeAck, protocol.Ack{}); err != nil {
				t.Errorf("ack: %v", err)
				return
			}
			if err := protocol.WriteJSON(srv, protocol.TypeFileOffer, protocol.Offer{
				Name: "remote.bin", Size: int64(len(payload)), SHA256: sha,
			}); err != nil {
				t.Errorf("offer: %v", err)
				return
			}
			var ack protocol.FileAck
			if err := protocol.ReadJSON(srv, protocol.TypeFileAck, &ack); err != nil {
				t.Errorf("file ack: %v", err)
				return
			}
			if n == 0 {
				if ack.Offset != 0 {
					t.Errorf("first ack offset = %d, want 0", ack.Offset)
					return
				}
				if err := protocol.WriteFrame(srv, protocol.TypeFileChunk,
					protocol.EncodeChunk(0, payload[:protocol.FileChunkSize])); err != nil {
					t.Errorf("chunk: %v", err)
					return
				}
				<-gate // stop streaming: the client's next Read must time out
				return
			}
			mu.Lock()
			resume = ack.Offset
			mu.Unlock()
			if ack.Offset != protocol.FileChunkSize {
				t.Errorf("resume ack offset = %d, want %d", ack.Offset, protocol.FileChunkSize)
				return
			}
			off := ack.Offset
			for off < int64(len(payload)) {
				n := int64(protocol.FileChunkSize)
				if remain := int64(len(payload)) - off; remain < n {
					n = remain
				}
				if err := protocol.WriteFrame(srv, protocol.TypeFileChunk,
					protocol.EncodeChunk(off, payload[off:off+n])); err != nil {
					t.Errorf("resume chunk at %d: %v", off, err)
					return
				}
				off += n
			}
			if err := protocol.WriteJSON(srv, protocol.TypeFileDone, protocol.FileDone{SHA256: sha}); err != nil {
				t.Errorf("done: %v", err)
			}
		}),
	}
	p := vault.Profile{Host: "vps.example.com", IP: "203.0.113.7"}
	dest := filepath.Join(t.TempDir(), "remote.bin")

	if err := Get(context.Background(), p, []byte("verifier"), "/var/log/remote.bin", dest, TransferOptions{}); err != nil {
		t.Fatalf("get after stall: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("download = %d bytes, want %d", len(got), len(payload))
	}
	mu.Lock()
	defer mu.Unlock()
	if dials != 2 {
		t.Fatalf("dials = %d, want 2", dials)
	}
	if resume != protocol.FileChunkSize {
		t.Fatalf("resumed at %d, want %d", resume, protocol.FileChunkSize)
	}
}

// A fired transfer deadline surfaces from the WebSocket carriage as
// context.Canceled. It must read as a timeout (exit 1) and stay resumable,
// while a real caller cancellation must stay unwrapped (exit 130).
func TestTransferIOErrClassifiesDeadlineAsTimeout(t *testing.T) {
	live := context.Background()

	timedOut := transferIOErr(live, "waiting for the server's resume ack", context.Canceled)
	if !isStall(timedOut) {
		t.Fatalf("deadline error is not resumable: %v", timedOut)
	}
	if got := ExitCode(timedOut); got != 1 {
		t.Fatalf("deadline ExitCode = %d, want 1 (%v)", got, timedOut)
	}
	if !strings.Contains(timedOut.Error(), "timed out") {
		t.Fatalf("deadline error = %q, want a timeout", timedOut)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	interrupted := transferIOErr(ctx, "waiting", context.Canceled)
	if isStall(interrupted) {
		t.Fatalf("caller cancellation marked resumable: %v", interrupted)
	}
	if !errors.Is(interrupted, context.Canceled) || ExitCode(interrupted) != 130 {
		t.Fatalf("caller cancellation = %v (exit %d), want context.Canceled/130",
			interrupted, ExitCode(interrupted))
	}

	dead := transferIOErr(live, "reading", io.EOF)
	if !isStall(dead) || !errors.Is(dead, io.EOF) {
		t.Fatalf("transport failure = %v, want a resumable wrap of EOF", dead)
	}
}

// A server that takes the offer but never acks it must not park the put on
// the handshake deadline (and then report it as Ctrl-C). The ack wait is
// bounded like every other transfer read, so the attempt retries and the
// retry starts from the ack it gets.
func TestPutResumesAfterStalledAck(t *testing.T) {
	shrinkTransferTiming(t)

	payload := bytes.Repeat([]byte("abcdefghij"), 10000) // 100000 B
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	old := protoDials
	t.Cleanup(func() { protoDials = old })

	var (
		mu    sync.Mutex
		dials int
		wg    sync.WaitGroup
	)
	protoDials = map[string]dialFn{
		"tcp": pipeDialer(func(srv net.Conn, n int) {
			wg.Add(1)
			defer wg.Done()
			defer srv.Close()
			mu.Lock()
			dials++
			mu.Unlock()
			scriptHandshake(t, srv)
			if err := protocol.WriteJSON(srv, protocol.TypeAck, protocol.Ack{}); err != nil {
				t.Errorf("ack: %v", err)
				return
			}
			typ, _, err := protocol.ReadFrame(srv)
			if err != nil || typ != protocol.TypeFileOffer {
				t.Errorf("offer frame = %#02x %v", typ, err)
				return
			}
			if n == 0 {
				// Hold the ack past the transfer deadline, then hang up.
				time.Sleep(2 * transferStall)
				return
			}
			if err := protocol.WriteJSON(srv, protocol.TypeFileAck, protocol.FileAck{Offset: 0}); err != nil {
				t.Errorf("resume ack: %v", err)
				return
			}
			want := int64(0)
			for {
				typ, fpayload, err := protocol.ReadFrame(srv)
				if err != nil {
					t.Errorf("frame after resume: %v", err)
					return
				}
				if typ == protocol.TypeFileDone {
					var done protocol.FileDone
					if json.Unmarshal(fpayload, &done) != nil || done.SHA256 != wantSHA {
						t.Errorf("file done = %s, want %s", done.SHA256, wantSHA)
					}
					_ = protocol.WriteJSON(srv, protocol.TypeExit, protocol.ExitMsg{})
					return
				}
				if typ != protocol.TypeFileChunk {
					t.Errorf("unexpected frame %#02x after resume", typ)
					return
				}
				off, data, derr := protocol.DecodeChunk(fpayload)
				if derr != nil || off != want {
					t.Errorf("chunk off = %d err = %v, want %d", off, derr, want)
					return
				}
				want = off + int64(len(data))
			}
		}),
	}

	p := vault.Profile{Host: "vps.example.com", IP: "203.0.113.7"}
	local := filepath.Join(t.TempDir(), "src.bin")
	if err := os.WriteFile(local, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Put(context.Background(), p, []byte("verifier"), local, "/root/src.bin", TransferOptions{}); err != nil {
		t.Fatalf("put after stalled ack: %v", err)
	}
	wg.Wait() // keep attempt 0's goroutine from logging after the test ends

	mu.Lock()
	defer mu.Unlock()
	if dials != 2 {
		t.Fatalf("dials = %d, want 2 (one stalled ack + one resume)", dials)
	}
}

func frameBytes(t *testing.T, frames ...func(*bytes.Buffer) error) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, f := range frames {
		if err := f(&buf); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// H2: a replayed Exit{non-zero} is a failed transfer, not "already
// done" — only Exit{0} completes via the duplicate path.
func TestAwaitFileAckExitCodeVerdict(t *testing.T) {
	ctx := context.Background()
	exit := func(code int) []byte {
		var buf bytes.Buffer
		if err := protocol.WriteJSON(&buf, protocol.TypeExit, protocol.ExitMsg{Code: code}); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	_, done, err := awaitFileAck(ctx, bytes.NewReader(exit(1)))
	if err == nil || !strings.Contains(err.Error(), "exit 1") || done {
		t.Fatalf("Exit{1}: done=%v err=%v, want failure", done, err)
	}
	_, done, err = awaitFileAck(ctx, bytes.NewReader(exit(0)))
	if err != nil || !done {
		t.Fatalf("Exit{0}: done=%v err=%v, want done", done, err)
	}
}

// H2 (http bulk): consumeOneShotPut must not report success on a
// non-zero Exit (e.g. a replayed failed put).
func TestConsumeOneShotPutExitCodeVerdict(t *testing.T) {
	put := func(code int) []byte {
		return frameBytes(t,
			func(b *bytes.Buffer) error { return protocol.WriteJSON(b, protocol.TypeAck, protocol.Ack{}) },
			func(b *bytes.Buffer) error {
				return protocol.WriteJSON(b, protocol.TypeFileAck, protocol.FileAck{Offset: 0})
			},
			func(b *bytes.Buffer) error {
				return protocol.WriteJSON(b, protocol.TypeExit, protocol.ExitMsg{Code: code})
			},
		)
	}
	if err := consumeOneShotPut(put(1), TransferOptions{}, 3); err == nil || !strings.Contains(err.Error(), "exit 1") {
		t.Fatalf("Exit{1} err = %v, want exit-1 failure", err)
	}
	if err := consumeOneShotPut(put(0), TransferOptions{}, 3); err != nil {
		t.Fatalf("Exit{0} err = %v, want nil", err)
	}
}

// H3 (http bulk): Exit{0} alone (or after only an offer) is not a
// completed download — offer + chunks + hash-verified FileDone are
// required before Exit is accepted as success.
func TestConsumeOneShotGetRequiresOfferChunksDone(t *testing.T) {
	payload := []byte("one-shot get payload")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	ack := func(b *bytes.Buffer) error { return protocol.WriteJSON(b, protocol.TypeAck, protocol.Ack{}) }
	offer := func(b *bytes.Buffer) error {
		return protocol.WriteJSON(b, protocol.TypeFileOffer, protocol.Offer{Name: "f.bin", Size: int64(len(payload))})
	}
	chunk := func(b *bytes.Buffer) error {
		return protocol.WriteFrame(b, protocol.TypeFileChunk, protocol.EncodeChunk(0, payload))
	}
	doneF := func(b *bytes.Buffer) error {
		return protocol.WriteJSON(b, protocol.TypeFileDone, protocol.FileDone{SHA256: sha})
	}
	exit := func(code int) func(*bytes.Buffer) error {
		return func(b *bytes.Buffer) error {
			return protocol.WriteJSON(b, protocol.TypeExit, protocol.ExitMsg{Code: code})
		}
	}
	dir := t.TempDir()
	dest := func(name string) string { return filepath.Join(dir, name) }

	if err := consumeOneShotGet(context.Background(), frameBytes(t, ack, exit(0)), dest("a.bin"), 0, TransferOptions{}); err == nil {
		t.Fatal("Ack+Exit{0} with no offer/done accepted as success")
	}
	if err := consumeOneShotGet(context.Background(), frameBytes(t, ack, offer, exit(0)), dest("b.bin"), 0, TransferOptions{}); err == nil {
		t.Fatal("offer+Exit{0} with no FileDone accepted as success")
	}
	if err := consumeOneShotGet(context.Background(), frameBytes(t, ack, offer, chunk, doneF, exit(1)), dest("c.bin"), 0, TransferOptions{}); err == nil {
		t.Fatal("complete frames + Exit{1} accepted as success")
	}
	if err := consumeOneShotGet(context.Background(), frameBytes(t, ack, offer, chunk, doneF, exit(0)), dest("d.bin"), 0, TransferOptions{}); err != nil {
		t.Fatalf("complete download err = %v, want nil", err)
	}
	got, err := os.ReadFile(dest("d.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("download = %q, want %q", got, payload)
	}
}

// N7(a): FileDone checks size BEFORE hash (getOnce order in
// transfer.go): a short stream reports "incomplete transfer" and keeps
// its partial for resume, instead of a sha256 mismatch that discards
// the destination.
func TestConsumeOneShotGetSizeBeforeHash(t *testing.T) {
	payload := []byte("hello world")
	dest := filepath.Join(t.TempDir(), "short.bin")
	frames := frameBytes(t,
		func(b *bytes.Buffer) error { return protocol.WriteJSON(b, protocol.TypeAck, protocol.Ack{}) },
		func(b *bytes.Buffer) error {
			return protocol.WriteJSON(b, protocol.TypeFileOffer, protocol.Offer{Name: "short.bin", Size: int64(len(payload))})
		},
		func(b *bytes.Buffer) error {
			return protocol.WriteFrame(b, protocol.TypeFileChunk, protocol.EncodeChunk(0, payload[:5]))
		},
		func(b *bytes.Buffer) error {
			// Wrong hash on purpose: the size verdict must win.
			return protocol.WriteJSON(b, protocol.TypeFileDone, protocol.FileDone{SHA256: strings.Repeat("00", 32)})
		},
		func(b *bytes.Buffer) error {
			return protocol.WriteJSON(b, protocol.TypeExit, protocol.ExitMsg{Code: 0})
		},
	)
	err := consumeOneShotGet(context.Background(), frames, dest, 0, TransferOptions{})
	if err == nil || !strings.Contains(err.Error(), "incomplete transfer: got 5 of 11 bytes") {
		t.Fatalf("err=%v, want incomplete-transfer (size checked before hash)", err)
	}
	got, rerr := os.ReadFile(dest)
	if rerr != nil {
		t.Fatalf("partial discarded on a size verdict: %v", rerr)
	}
	if !bytes.Equal(got, payload[:5]) {
		t.Fatalf("partial=%q, want the received prefix for resume", got)
	}
}

// N7(b): a directory destination is predicted before the Hello is sealed
// (sanitized Base of the remote path — the server's offer name), so the
// predicted file's size becomes the resume offset; a mismatched offer is
// refused before the offered file is opened/truncated.
func TestConsumeOneShotGetPredictedDest(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("hello world")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])

	predicted, ok := predictedDownloadDest("/remote/dir/report.txt", dir)
	if !ok || predicted != filepath.Join(dir, "report.txt") {
		t.Fatalf("predicted=%q ok=%v, want dir/report.txt", predicted, ok)
	}
	if _, ok := predictedDownloadDest("/remote/report.txt", filepath.Join(dir, "nope")); ok {
		t.Fatal("missing localPath must not predict a destination")
	}
	if _, ok := predictedDownloadDest("/", dir); ok {
		t.Fatal("unsafe predicted name must not predict a destination")
	}

	framesFrom := func(off int64) []byte {
		return frameBytes(t,
			func(b *bytes.Buffer) error { return protocol.WriteJSON(b, protocol.TypeAck, protocol.Ack{}) },
			func(b *bytes.Buffer) error {
				return protocol.WriteJSON(b, protocol.TypeFileOffer, protocol.Offer{Name: "report.txt", Size: int64(len(payload))})
			},
			func(b *bytes.Buffer) error {
				return protocol.WriteFrame(b, protocol.TypeFileChunk, protocol.EncodeChunk(off, payload[off:]))
			},
			func(b *bytes.Buffer) error {
				return protocol.WriteJSON(b, protocol.TypeFileDone, protocol.FileDone{SHA256: sha})
			},
			func(b *bytes.Buffer) error {
				return protocol.WriteJSON(b, protocol.TypeExit, protocol.ExitMsg{Code: 0})
			},
		)
	}

	// Resume: predicted partial (5 bytes) is the Hello offset, so the
	// stream starts at 5 and completes the file without re-receiving
	// the prefix (a reset-to-zero would fault on the chunk offset).
	if err := os.WriteFile(predicted, payload[:5], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := consumeOneShotGetPredicted(context.Background(), framesFrom(5), dir, 5, predicted, TransferOptions{}); err != nil {
		t.Fatalf("predicted resume: %v", err)
	}
	if got, err := os.ReadFile(predicted); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resumed file=%q err=%v", got, err)
	}

	// Mismatch: the server offers a different name than predicted. The
	// offered file must be left exactly as it was — no open, no
	// truncate-to-the-predicted-offset before any hash verdict.
	other := filepath.Join(dir, "other.bin")
	if err := os.WriteFile(other, []byte("keep me intact"), 0o600); err != nil {
		t.Fatal(err)
	}
	mismatch := frameBytes(t,
		func(b *bytes.Buffer) error { return protocol.WriteJSON(b, protocol.TypeAck, protocol.Ack{}) },
		func(b *bytes.Buffer) error {
			return protocol.WriteJSON(b, protocol.TypeFileOffer, protocol.Offer{Name: "other.bin", Size: int64(len(payload))})
		},
		func(b *bytes.Buffer) error {
			return protocol.WriteJSON(b, protocol.TypeExit, protocol.ExitMsg{Code: 0})
		},
	)
	err := consumeOneShotGetPredicted(context.Background(), mismatch, dir, 5, predicted, TransferOptions{})
	if err == nil || !strings.Contains(err.Error(), "predicted as") {
		t.Fatalf("err=%v, want predicted-destination mismatch", err)
	}
	if got, rerr := os.ReadFile(other); rerr != nil || string(got) != "keep me intact" {
		t.Fatalf("offered file touched on mismatch: %q err=%v", got, rerr)
	}
}

// H5: the one-shot reply cap must match the server's 64 MiB response
// buffer (and the bulk reply cap), not the old client-only 16 MiB.
func TestMaxHTTPReplyMatchesServerCap(t *testing.T) {
	if maxHTTPReply != 64<<20 {
		t.Fatalf("maxHTTPReply = %d, want %d (64 MiB, server maxHTTPResponse)", maxHTTPReply, 64<<20)
	}
	if maxHTTPReply != maxBulkReply {
		t.Fatalf("maxHTTPReply = %d, maxBulkReply = %d, want equal caps", maxHTTPReply, maxBulkReply)
	}
}
