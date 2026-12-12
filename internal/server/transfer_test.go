package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"vpscontroller/internal/client"
	"vpscontroller/internal/config"
	"vpscontroller/internal/protocol"
)

// srcFile writes size bytes of deterministic content to a temp file and
// returns its path plus the lowercase hex SHA-256 of that content.
func srcFile(t *testing.T, size int) (string, string) {
	t.Helper()
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i*7 + i>>8)
	}
	sum := sha256.Sum256(b)
	path := filepath.Join(t.TempDir(), "src.bin")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, hex.EncodeToString(sum[:])
}

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// (a) put 5 MiB, get it back — hashes match on both legs.
func TestTransferPutGetRoundTrip(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	local, wantSHA := srcFile(t, 5<<20)
	remote := filepath.Join(t.TempDir(), "remote.bin")
	if err := client.Put(testCtx(t), p, f.verifier, local, remote, client.TransferOptions{}); err != nil {
		t.Fatalf("put: %v", err)
	}
	if got := fileSHA(t, remote); got != wantSHA {
		t.Fatalf("put sha = %s, want %s", got, wantSHA)
	}
	down := t.TempDir()
	if err := client.Get(testCtx(t), p, f.verifier, remote, down, client.TransferOptions{}); err != nil {
		t.Fatalf("get: %v", err)
	}
	if got := fileSHA(t, filepath.Join(down, "remote.bin")); got != wantSHA {
		t.Fatalf("get sha = %s, want %s", got, wantSHA)
	}
}

// (b) a pre-seeded .part is resumed: no chunk carries bytes below the seed
// and the transfer is strictly smaller than the whole file.
func TestTransferPutResumesFromPreseededPart(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	local, wantSHA := srcFile(t, 5<<20)
	remote := filepath.Join(t.TempDir(), "remote.bin")
	body, err := os.ReadFile(local)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(remote+".part", body[:1<<20], 0o600); err != nil {
		t.Fatal(err)
	}
	first := int64(-1)
	var total int64
	err = client.Put(testCtx(t), p, f.verifier, local, remote, client.TransferOptions{Progress: func(done, tot int64) {
		total = tot
		if first < 0 {
			first = done
		}
	}})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if first != 1<<20 {
		t.Fatalf("first progress = %d, want resume at %d", first, 1<<20)
	}
	if int64(5<<20)-first >= 5<<20 {
		t.Fatalf("transferred %d bytes, want < %d", int64(5<<20)-first, 5<<20)
	}
	if total != 5<<20 {
		t.Fatalf("progress total = %d, want %d", total, 5<<20)
	}
	if got := fileSHA(t, remote); got != wantSHA {
		t.Fatalf("sha = %s, want %s", got, wantSHA)
	}
}

// Review Critical #2: a stale .part LARGER than the new local file must be
// truncated down to the offered size — the old code acked the oversize
// offset, the client hard-failed before sending any frames, and the .part
// was never hash-checked/discarded, bricking retries for that path forever.
// With the clamp the first attempt hash-mismatches (stale content) and
// discards the .part; the retry then succeeds.
func TestTransferPutOversizedPartResume(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	local, wantSHA := srcFile(t, 1<<10)
	remote := filepath.Join(t.TempDir(), "remote.bin")
	// Stale staging left by an earlier, larger upload.
	if err := os.WriteFile(remote+".part", make([]byte, 4<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.Put(testCtx(t), p, f.verifier, local, remote, client.TransferOptions{}); err == nil {
		t.Fatal("first put over stale oversized .part: want sha mismatch, got nil")
	}
	if _, err := os.Stat(remote + ".part"); !os.IsNotExist(err) {
		t.Fatalf(".part not discarded after sha mismatch: %v", err)
	}
	if err := client.Put(testCtx(t), p, f.verifier, local, remote, client.TransferOptions{}); err != nil {
		t.Fatalf("retry after discard: %v", err)
	}
	if got := fileSHA(t, remote); got != wantSHA {
		t.Fatalf("sha = %s, want %s", got, wantSHA)
	}
}

// (c) a get aborted mid-stream leaves a partial local file; re-issuing
// resumes from it and the final hash matches.
func TestTransferGetResumesAfterAbort(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	local, wantSHA := srcFile(t, 5<<20)
	body, err := os.ReadFile(local)
	if err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(t.TempDir(), "remote.bin")
	if err := os.WriteFile(remote, body, 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "got.bin")
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	err = client.Get(ctx, p, f.verifier, remote, dest, client.TransferOptions{Progress: func(done, _ int64) {
		if done > 0 {
			cancel()
		}
	}})
	if err == nil {
		t.Fatal("want abort error, got nil")
	}
	fi, serr := os.Stat(dest)
	if serr != nil {
		t.Fatalf("partial file: %v", serr)
	}
	if fi.Size() <= 0 || fi.Size() >= 5<<20 {
		t.Fatalf("partial size = %d, want in (0, %d)", fi.Size(), 5<<20)
	}
	if err := client.Get(testCtx(t), p, f.verifier, remote, dest, client.TransferOptions{}); err != nil {
		t.Fatalf("resumed get: %v", err)
	}
	if got := fileSHA(t, dest); got != wantSHA {
		t.Fatalf("sha = %s, want %s", got, wantSHA)
	}
}

// (d) a FileDone whose hash doesn't match the staged bytes is rejected with
// the stable string, the .part is discarded, and a retry from zero works —
// driven frame-by-frame over net.Pipe + ServeConn.
func TestTransferPutShaMismatchDiscardsPart(t *testing.T) {
	core, dev := testCore(t)
	meta := ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub}
	cli, done := startConn(core, meta)
	defer cli.Close()

	target := filepath.Join(t.TempDir(), "target.bin")
	right := []byte("the correct bytes for the hash we will claim")
	wrong := []byte("different bytes, wrong hash claimed below")

	challenge(t, cli)
	hello(t, cli, protocol.Hello{
		Session: "put", OpID: hexOpID(t), Name: target, Size: int64(len(wrong)),
	})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want ack, got %#02x", typ)
	}
	if err := protocol.WriteJSON(cli, protocol.TypeFileOffer, protocol.Offer{
		Name: target, Size: int64(len(wrong)), Offset: int64(len(wrong)),
	}); err != nil {
		t.Fatal(err)
	}
	if typ, payload := readFrameT(t, cli); typ != protocol.TypeFileAck {
		t.Fatalf("want file ack, got %#02x %s", typ, payload)
	}
	if err := protocol.WriteFrame(cli, protocol.TypeFileChunk, protocol.EncodeChunk(0, wrong)); err != nil {
		t.Fatal(err)
	}
	rightSum := sha256.Sum256(right)
	if err := protocol.WriteJSON(cli, protocol.TypeFileDone, protocol.FileDone{
		SHA256: hex.EncodeToString(rightSum[:]),
	}); err != nil {
		t.Fatal(err)
	}
	typ, payload := readFrameT(t, cli)
	if typ != protocol.TypeError || string(payload) != `{"msg":"sha256 mismatch"}` {
		t.Fatalf("want sha256 mismatch, got %#02x %s", typ, payload)
	}
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeExit {
		t.Fatalf("want exit, got %#02x", typ)
	}
	if _, err := os.Stat(target + ".part"); !os.IsNotExist(err) {
		t.Fatalf(".part survived mismatch: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("target written despite mismatch: %v", err)
	}
	_ = cli.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}

	// retry from zero on a fresh connection: staging was discarded, so the
	// upload restarts and succeeds
	cli, done = startConn(core, meta)
	defer cli.Close()
	challenge(t, cli)
	hello(t, cli, protocol.Hello{
		Session: "put", OpID: hexOpID(t), Name: target, Size: int64(len(right)),
	})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want ack, got %#02x", typ)
	}
	if err := protocol.WriteJSON(cli, protocol.TypeFileOffer, protocol.Offer{
		Name: target, Size: int64(len(right)), Offset: int64(len(right)),
	}); err != nil {
		t.Fatal(err)
	}
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeFileAck {
		t.Fatalf("want file ack, got %#02x", typ)
	}
	if err := protocol.WriteFrame(cli, protocol.TypeFileChunk, protocol.EncodeChunk(0, right)); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteJSON(cli, protocol.TypeFileDone, protocol.FileDone{
		SHA256: hex.EncodeToString(rightSum[:]),
	}); err != nil {
		t.Fatal(err)
	}
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeExit {
		t.Fatalf("want exit, got %#02x", typ)
	}
	got := fileSHA(t, target)
	want := hex.EncodeToString(rightSum[:])
	if got != want {
		t.Fatalf("sha = %s, want %s", got, want)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
}

// (e) put onto an existing non-regular file is refused with the stable string.
func TestTransferPutNonRegularTarget(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	local, _ := srcFile(t, 4096)
	err := client.Put(testCtx(t), p, f.verifier, local, "/dev/null", client.TransferOptions{})
	if err == nil || err.Error() != "not a regular file — refused" {
		t.Fatalf("err = %v, want not a regular file — refused", err)
	}
}

// (f) get from a FIFO is refused with the same string.
func TestTransferGetNonRegularSource(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "got.bin")
	err := client.Get(testCtx(t), p, f.verifier, fifo, dest, client.TransferOptions{})
	if err == nil || err.Error() != "not a regular file — refused" {
		t.Fatalf("err = %v, want not a regular file — refused", err)
	}
}

// (g) a pre-created symlink at the staging path is never followed: the
// target's original content survives untouched.
func TestTransferPutRefusesSymlinkPart(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(target, []byte("SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	evil := filepath.Join(dir, "evil")
	if err := os.WriteFile(evil, []byte("EVIL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evil, target+".part"); err != nil {
		t.Fatal(err)
	}
	local, _ := srcFile(t, 4096)
	if err := client.Put(testCtx(t), p, f.verifier, local, target, client.TransferOptions{}); err == nil {
		t.Fatal("want refusal for symlinked .part, got nil")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "SENTINEL" {
		t.Fatalf("target = %q, want SENTINEL", got)
	}
	if b, _ := os.ReadFile(evil); string(b) != "EVIL" {
		t.Fatalf("symlink target = %q, want EVIL", b)
	}
}

// (h) a Hello/offer larger than MaxTransferBytes is refused before staging.
func TestTransferPutSizeCap(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	if err := config.Modify(f.dir, func(s *config.Server) error {
		s.MaxTransferBytes = 1 << 10
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	local, _ := srcFile(t, 4096)
	remote := filepath.Join(t.TempDir(), "remote.bin")
	err := client.Put(testCtx(t), p, f.verifier, local, remote, client.TransferOptions{})
	if err == nil || err.Error() != "file too large" {
		t.Fatalf("err = %v, want file too large", err)
	}
	if _, err := os.Stat(remote); !os.IsNotExist(err) {
		t.Fatalf("target written despite cap: %v", err)
	}
}

// (j) regression: run and shell still work after the dispatch extension.
func TestTransferRunShellRegression(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	code, err := client.RunOnce(testCtx(t), p, f.verifier, "echo ok", io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("run: code=%d err=%v", code, err)
	}
	// feed the interactive shell a scripted exit through a piped stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = oldStdin; _ = r.Close(); _ = w.Close() })
	if _, err := io.WriteString(w, "exit\n"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if code, err := client.Shell(testCtx(t), p, f.verifier, client.ShellHooks{}); err != nil || code != 0 {
		t.Fatalf("shell: code=%d err=%v", code, err)
	}
}

// putTarget applies cp semantics: an existing directory takes the offered
// file name, anything else is used verbatim.
func TestPutTargetDirectorySemantics(t *testing.T) {
	dir := t.TempDir()
	for _, dst := range []string{dir, dir + "/"} {
		got, err := putTarget(dst, "notes.txt")
		if err != nil || got != filepath.Join(dir, "notes.txt") {
			t.Errorf("putTarget(%q) = %q, %v", dst, got, err)
		}
	}
	// An explicit filename always wins.
	full := filepath.Join(dir, "other.txt")
	if got, err := putTarget(full, "notes.txt"); err != nil || got != full {
		t.Errorf("explicit filename = %q, %v, want %q", got, err, full)
	}
	// A nameless offer cannot be placed inside a directory.
	if _, err := putTarget(dir, ""); err == nil {
		t.Error("want an error for a directory with no usable filename")
	}
	// A symlink to a directory is left alone (Lstat, not Stat) so the
	// regular-file guard below refuses it instead of following the link.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if got, err := putTarget(link, "notes.txt"); err != nil || got != link {
		t.Errorf("symlinked dir = %q, %v, want it left for the guard", got, err)
	}
}

// A leading ~ in a transfer path means the daemon account's home, in both
// directions — remote paths behave like a shell, not a literal "~" directory.
func TestTransferExpandsTilde(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	f := startMux(t)
	p := f.enroll("laptop")
	local, wantSHA := srcFile(t, 2048)
	if err := client.Put(testCtx(t), p, f.verifier, local, "~/upload.bin", client.TransferOptions{}); err != nil {
		t.Fatalf("put: %v", err)
	}
	if got := fileSHA(t, filepath.Join(home, "upload.bin")); got != wantSHA {
		t.Fatalf("~/upload.bin sha = %s, want %s", got, wantSHA)
	}
	down := t.TempDir()
	if err := client.Get(testCtx(t), p, f.verifier, "~/upload.bin", down, client.TransferOptions{}); err != nil {
		t.Fatalf("get: %v", err)
	}
	if got := fileSHA(t, filepath.Join(down, "upload.bin")); got != wantSHA {
		t.Fatalf("downloaded sha = %s, want %s", got, wantSHA)
	}
}

// A put into a directory lands under the local basename, with or without the
// trailing slash; an explicit filename still wins.
func TestTransferPutIntoDirectory(t *testing.T) {
	f := startMux(t)
	p := f.enroll("laptop")
	local, wantSHA := srcFile(t, 4096)
	dir := t.TempDir()
	for _, dst := range []string{dir, dir + "/"} {
		want := filepath.Join(dir, "src.bin")
		_ = os.Remove(want)
		if err := client.Put(testCtx(t), p, f.verifier, local, dst, client.TransferOptions{}); err != nil {
			t.Fatalf("put into %q: %v", dst, err)
		}
		if got := fileSHA(t, want); got != wantSHA {
			t.Fatalf("put into %q sha = %s, want %s", dst, got, wantSHA)
		}
	}
	renamed := filepath.Join(dir, "renamed.bin")
	if err := client.Put(testCtx(t), p, f.verifier, local, renamed, client.TransferOptions{}); err != nil {
		t.Fatalf("put as filename: %v", err)
	}
	if got := fileSHA(t, renamed); got != wantSHA {
		t.Fatalf("renamed sha = %s, want %s", got, wantSHA)
	}
}

// A put whose client stops sending mid-stream must free the single session
// slot at the transfer read deadline. The idle watchdog only fires between
// writes, so without the deadline a wedged transfer holds the slot for the
// whole idle window and every other connection is refused as busy.
func TestPutStalledReadFreesSlot(t *testing.T) {
	old := transferFrameTimeout
	t.Cleanup(func() { transferFrameTimeout = old })
	transferFrameTimeout = 150 * time.Millisecond

	core, dev := testCore(t) // IdleSec 600: only the transfer deadline can free this
	meta := ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub}
	cli, done := startConn(core, meta)
	defer cli.Close()

	target := filepath.Join(t.TempDir(), "stalled.bin")
	payload := []byte("staged before the client vanished")

	challenge(t, cli)
	hello(t, cli, protocol.Hello{
		Session: "put", OpID: hexOpID(t), Name: target, Size: int64(len(payload)),
	})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want ack, got %#02x", typ)
	}
	if err := protocol.WriteJSON(cli, protocol.TypeFileOffer, protocol.Offer{
		Name: target, Size: int64(len(payload)), Offset: int64(len(payload)),
	}); err != nil {
		t.Fatal(err)
	}
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeFileAck {
		t.Fatalf("want file ack, got %#02x", typ)
	}
	if err := protocol.WriteFrame(cli, protocol.TypeFileChunk,
		protocol.EncodeChunk(0, payload)); err != nil {
		t.Fatal(err)
	}
	// Now go silent: the server's next frame read must time out.

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled put ended the session without an error")
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("stalled put error = %v, want deadline exceeded", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stalled put kept the session slot past the transfer deadline")
	}

	// The slot must be free again right away, not after the idle close.
	cli2, done2 := startConn(core, meta)
	challenge(t, cli2)
	hello(t, cli2, protocol.Hello{
		Session: "put", OpID: hexOpID(t), Name: target, Size: int64(len(payload)),
	})
	if typ, p := readFrameT(t, cli2); typ != protocol.TypeAck {
		_ = cli2.Close()
		t.Fatalf("session refused after the slot was freed: %#02x %s", typ, p)
	}
	_ = cli2.Close()
	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("second session did not exit after close")
	}
}

// H2: a failed put (sha mismatch → Error+Exit{1}) replayed under the
// same op_id must replay the failure, not a bare successful-looking
// Exit. The duplicate never re-executes and never re-streams: its
// post-Ack frames are the recorded Error and Exit{1}.
func TestTransferPutFailedReplayIsNotSuccess(t *testing.T) {
	core, dev := testCore(t)
	meta := ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub}
	target := filepath.Join(t.TempDir(), "target.bin")
	wrong := []byte("different bytes, wrong hash claimed below")
	rightSum := sha256.Sum256([]byte("the correct bytes"))
	op := hexOpID(t)

	cli, done := startConn(core, meta)
	challenge(t, cli)
	hello(t, cli, protocol.Hello{
		Session: "put", OpID: op, Name: target, Size: int64(len(wrong)),
	})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want ack, got %#02x", typ)
	}
	if err := protocol.WriteJSON(cli, protocol.TypeFileOffer, protocol.Offer{
		Name: target, Size: int64(len(wrong)), Offset: int64(len(wrong)),
	}); err != nil {
		t.Fatal(err)
	}
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeFileAck {
		t.Fatalf("want file ack, got %#02x", typ)
	}
	if err := protocol.WriteFrame(cli, protocol.TypeFileChunk, protocol.EncodeChunk(0, wrong)); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteJSON(cli, protocol.TypeFileDone, protocol.FileDone{
		SHA256: hex.EncodeToString(rightSum[:]),
	}); err != nil {
		t.Fatal(err)
	}
	if typ, payload := readFrameT(t, cli); typ != protocol.TypeError || string(payload) != `{"msg":"sha256 mismatch"}` {
		t.Fatalf("want sha mismatch, got %#02x %s", typ, payload)
	}
	if typ, payload := readFrameT(t, cli); typ != protocol.TypeExit || exitCode(t, payload) != 1 {
		t.Fatalf("want exit 1, got %#02x %s", typ, payload)
	}
	_ = cli.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}

	// Duplicate presentation of the same op: replayed Error+Exit{1}.
	cli, done = startConn(core, meta)
	defer cli.Close()
	challenge(t, cli)
	hello(t, cli, protocol.Hello{
		Session: "put", OpID: op, Name: target, Size: int64(len(wrong)),
	})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("duplicate want ack, got %#02x", typ)
	}
	if typ, payload := readFrameT(t, cli); typ != protocol.TypeError || string(payload) != `{"msg":"sha256 mismatch"}` {
		t.Fatalf("duplicate want replayed sha mismatch, got %#02x %s", typ, payload)
	}
	if typ, payload := readFrameT(t, cli); typ != protocol.TypeExit || exitCode(t, payload) != 1 {
		t.Fatalf("duplicate want replayed exit 1, got %#02x %s", typ, payload)
	}
	_ = cli.Close()
	if err := <-done; err != nil {
		t.Fatalf("duplicate serve: %v", err)
	}
}

// H3: a completed get replayed under the same op_id delivers the
// recorded Offer, chunks and FileDone (plus Exit) — the duplicate
// streams nothing and needs no FileAck from the client.
func TestTransferGetReplayDeliversOfferChunksDone(t *testing.T) {
	core, dev := testCore(t)
	meta := ConnMeta{NeedsChallenge: true, PeerSerial: dev.Serial, PeerPub: dev.TlsPub}
	content := []byte("get replay payload, delivered twice")
	sum := sha256.Sum256(content)
	src := filepath.Join(t.TempDir(), "src.bin")
	if err := os.WriteFile(src, content, 0o600); err != nil {
		t.Fatal(err)
	}
	op := hexOpID(t)

	// First presentation: full fresh get.
	cli, done := startConn(core, meta)
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "get", OpID: op, Name: src})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("want ack, got %#02x", typ)
	}
	typ, payload := readFrameT(t, cli)
	if typ != protocol.TypeFileOffer {
		t.Fatalf("want offer, got %#02x %s", typ, payload)
	}
	var offer protocol.Offer
	if err := json.Unmarshal(payload, &offer); err != nil || offer.Size != int64(len(content)) {
		t.Fatalf("offer = %+v err=%v", offer, err)
	}
	if err := protocol.WriteJSON(cli, protocol.TypeFileAck, protocol.FileAck{Offset: 0}); err != nil {
		t.Fatal(err)
	}
	typ, payload = readFrameT(t, cli)
	if typ != protocol.TypeFileChunk {
		t.Fatalf("want chunk, got %#02x %s", typ, payload)
	}
	if off, data, derr := protocol.DecodeChunk(payload); derr != nil || off != 0 || string(data) != string(content) {
		t.Fatalf("chunk off=%d data=%q err=%v", off, data, derr)
	}
	typ, payload = readFrameT(t, cli)
	if typ != protocol.TypeFileDone {
		t.Fatalf("want done, got %#02x %s", typ, payload)
	}
	var fd protocol.FileDone
	if err := json.Unmarshal(payload, &fd); err != nil || fd.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("done = %+v err=%v", fd, err)
	}
	if typ, payload := readFrameT(t, cli); typ != protocol.TypeExit || exitCode(t, payload) != 0 {
		t.Fatalf("want exit 0, got %#02x %s", typ, payload)
	}
	_ = cli.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}

	// Duplicate: Ack, then the recorded Offer/chunk/FileDone/Exit —
	// no FileAck is written (the replaying server never reads one).
	cli, done = startConn(core, meta)
	defer cli.Close()
	challenge(t, cli)
	hello(t, cli, protocol.Hello{Session: "get", OpID: op, Name: src})
	if typ, _ := readFrameT(t, cli); typ != protocol.TypeAck {
		t.Fatalf("duplicate want ack, got %#02x", typ)
	}
	typ, payload = readFrameT(t, cli)
	if typ != protocol.TypeFileOffer {
		t.Fatalf("duplicate want replayed offer, got %#02x %s", typ, payload)
	}
	if err := json.Unmarshal(payload, &offer); err != nil || offer.Size != int64(len(content)) {
		t.Fatalf("duplicate offer = %+v err=%v", offer, err)
	}
	typ, payload = readFrameT(t, cli)
	if typ != protocol.TypeFileChunk {
		t.Fatalf("duplicate want replayed chunk, got %#02x %s", typ, payload)
	}
	if off, data, derr := protocol.DecodeChunk(payload); derr != nil || off != 0 || string(data) != string(content) {
		t.Fatalf("duplicate chunk off=%d data=%q err=%v", off, data, derr)
	}
	typ, payload = readFrameT(t, cli)
	if typ != protocol.TypeFileDone {
		t.Fatalf("duplicate want replayed done, got %#02x %s", typ, payload)
	}
	if err := json.Unmarshal(payload, &fd); err != nil || fd.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("duplicate done = %+v err=%v", fd, err)
	}
	if typ, payload := readFrameT(t, cli); typ != protocol.TypeExit || exitCode(t, payload) != 0 {
		t.Fatalf("duplicate want replayed exit 0, got %#02x %s", typ, payload)
	}
	_ = cli.Close()
	if err := <-done; err != nil {
		t.Fatalf("duplicate serve: %v", err)
	}
}
