package browsertls

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// echTestState saves and restores the injection points and empties the cache.
type echTestState struct {
	lookups int
	mu      sync.Mutex
	cfg     []byte
	ttl     time.Duration
	err     error
	now     time.Time
}

func startECHTest(t *testing.T) *echTestState {
	t.Helper()
	st := &echTestState{now: time.Unix(1_700_000_000, 0)}
	oldNow, oldLookup := echNow, echLookup
	echNow = func() time.Time { return st.now }
	echLookup = func(ctx context.Context, name string) ([]byte, time.Duration, error) {
		st.mu.Lock()
		defer st.mu.Unlock()
		st.lookups++
		return st.cfg, st.ttl, st.err
	}
	echMu.Lock()
	oldCache := echCache
	echCache = make(map[string]echEntry)
	echMu.Unlock()
	t.Cleanup(func() {
		echNow, echLookup = oldNow, oldLookup
		echMu.Lock()
		echCache = oldCache
		echMu.Unlock()
	})
	return st
}

func (s *echTestState) advance(d time.Duration) {
	s.mu.Lock()
	s.now = s.now.Add(d)
	s.mu.Unlock()
}

func (s *echTestState) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookups
}

func TestECHConfigForCachesPositiveResult(t *testing.T) {
	st := startECHTest(t)
	st.cfg = []byte{1, 2, 3}
	st.ttl = 300 * time.Second

	for i := 0; i < 2; i++ {
		cfg, err := ECHConfigFor(context.Background(), "example.com", ECHAuto)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cfg, st.cfg) {
			t.Fatalf("cfg = %x, want %x", cfg, st.cfg)
		}
	}
	if got := st.count(); got != 1 {
		t.Fatalf("lookups = %d, want 1", got)
	}
}

func TestECHConfigForClampsTTL(t *testing.T) {
	st := startECHTest(t)
	st.cfg = []byte{1}
	st.ttl = time.Second // clamped up to 60s

	if _, err := ECHConfigFor(context.Background(), "short.test", ECHAuto); err != nil {
		t.Fatal(err)
	}
	st.advance(59 * time.Second)
	if _, err := ECHConfigFor(context.Background(), "short.test", ECHAuto); err != nil {
		t.Fatal(err)
	}
	if got := st.count(); got != 1 {
		t.Fatalf("lookups after 59s = %d, want 1", got)
	}
	st.advance(2 * time.Second)
	if _, err := ECHConfigFor(context.Background(), "short.test", ECHAuto); err != nil {
		t.Fatal(err)
	}
	if got := st.count(); got != 2 {
		t.Fatalf("lookups after 61s = %d, want 2", got)
	}

	// A day-long record is clamped to one hour.
	st2 := startECHTest(t)
	st2.cfg = []byte{1}
	st2.ttl = 24 * time.Hour
	if _, err := ECHConfigFor(context.Background(), "long.test", ECHAuto); err != nil {
		t.Fatal(err)
	}
	st2.advance(3599 * time.Second)
	if _, err := ECHConfigFor(context.Background(), "long.test", ECHAuto); err != nil {
		t.Fatal(err)
	}
	if got := st2.count(); got != 1 {
		t.Fatalf("lookups after 3599s = %d, want 1", got)
	}
	st2.advance(2 * time.Second)
	if _, err := ECHConfigFor(context.Background(), "long.test", ECHAuto); err != nil {
		t.Fatal(err)
	}
	if got := st2.count(); got != 2 {
		t.Fatalf("lookups after 1h = %d, want 2", got)
	}
}

func TestECHConfigForNegativeCache(t *testing.T) {
	st := startECHTest(t)
	st.err = errors.New("doh down")

	cfg, err := ECHConfigFor(context.Background(), "example.com", ECHAuto)
	if err != nil || cfg != nil {
		t.Fatalf("auto with failed lookup = %x/%v, want nil/nil", cfg, err)
	}
	st.advance(59 * time.Second)
	if _, err := ECHConfigFor(context.Background(), "example.com", ECHAuto); err != nil {
		t.Fatal(err)
	}
	if got := st.count(); got != 1 {
		t.Fatalf("lookups after 59s = %d, want 1", got)
	}
	st.advance(2 * time.Second)
	if _, err := ECHConfigFor(context.Background(), "example.com", ECHAuto); err != nil {
		t.Fatal(err)
	}
	if got := st.count(); got != 2 {
		t.Fatalf("lookups after 61s = %d, want 2", got)
	}
}

func TestECHConfigForOffDoesNoWork(t *testing.T) {
	st := startECHTest(t)
	if _, err := ECHConfigFor(context.Background(), "example.com", ECHOff); err != nil {
		t.Fatal(err)
	}
	if got := st.count(); got != 0 {
		t.Fatalf("lookups = %d, want 0", got)
	}
}

func TestECHConfigForOnRequiresRecord(t *testing.T) {
	st := startECHTest(t)
	st.err = errors.New("doh down")
	if _, err := ECHConfigFor(context.Background(), "example.com", ECHOn); err == nil {
		t.Fatal("ECHOn accepted a failed lookup")
	}

	st2 := startECHTest(t)
	st2.cfg = nil // a valid answer with no ECH record
	if _, err := ECHConfigFor(context.Background(), "example.com", ECHOn); err == nil {
		t.Fatal("ECHOn accepted a record without ECH")
	}
}

func TestWithECHRetryUsesRetryConfigList(t *testing.T) {
	conn := &pipeConn{}
	var calls [][]byte
	got, err := withECHRetry(Config{ServerName: "example.com", ECHConfig: []byte("first"), ECHMode: ECHAuto},
		func(ech []byte) (net.Conn, error) {
			calls = append(calls, append([]byte(nil), ech...))
			if len(calls) == 1 {
				return nil, &utls.ECHRejectionError{RetryConfigList: []byte("retry")}
			}
			return conn, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if got != conn {
		t.Fatalf("conn = %v, want the successful attempt", got)
	}
	if len(calls) != 2 || !bytes.Equal(calls[0], []byte("first")) || !bytes.Equal(calls[1], []byte("retry")) {
		t.Fatalf("calls = %q, want [first retry]", calls)
	}
}

func TestWithECHRetryFallsBackWithoutECH(t *testing.T) {
	conn := &pipeConn{}
	var calls [][]byte
	_, err := withECHRetry(Config{ServerName: "example.com", ECHConfig: []byte("first"), ECHMode: ECHAuto},
		func(ech []byte) (net.Conn, error) {
			calls = append(calls, append([]byte(nil), ech...))
			if len(calls) < 3 {
				return nil, &utls.ECHRejectionError{RetryConfigList: []byte("retry")}
			}
			return conn, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 || len(calls[2]) != 0 {
		t.Fatalf("calls = %q, want two ECH attempts then none", calls)
	}
}

func TestWithECHRetryRequiredErrors(t *testing.T) {
	var calls int
	_, err := withECHRetry(Config{ServerName: "example.com", ECHConfig: []byte("first"), ECHMode: ECHOn},
		func(ech []byte) (net.Conn, error) {
			calls++
			return nil, &utls.ECHRejectionError{RetryConfigList: []byte("retry")}
		})
	if err == nil {
		t.Fatal("ECHOn accepted a rejected config")
	}
	if calls != 2 {
		t.Fatalf("attempts = %d, want 2", calls)
	}
	if !isECHRejection(err) {
		t.Fatalf("error %v lost the ECH rejection", err)
	}
}

func TestWithECHRetryNoConfigDoesNotRetry(t *testing.T) {
	var calls int
	_, err := withECHRetry(Config{ServerName: "example.com", ECHMode: ECHAuto},
		func(ech []byte) (net.Conn, error) {
			calls++
			return nil, &utls.ECHRejectionError{RetryConfigList: []byte("retry")}
		})
	if err == nil {
		t.Fatal("rejection without an offered config was swallowed")
	}
	if calls != 1 {
		t.Fatalf("attempts = %d, want 1", calls)
	}
}

func TestWithECHRetryPassesOtherErrorsThrough(t *testing.T) {
	want := errors.New("boom")
	var calls int
	_, err := withECHRetry(Config{ServerName: "example.com", ECHConfig: []byte("first"), ECHMode: ECHAuto},
		func(ech []byte) (net.Conn, error) {
			calls++
			return nil, want
		})
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
	if calls != 1 {
		t.Fatalf("attempts = %d, want 1", calls)
	}
}

// pipeConn is a non-nil net.Conn stand-in for the retry tests.
type pipeConn struct{ net.Conn }

func (p *pipeConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (p *pipeConn) Write(b []byte) (int, error)      { return len(b), nil }
func (p *pipeConn) Close() error                     { return nil }
func (p *pipeConn) LocalAddr() net.Addr              { return fakeAddr("local") }
func (p *pipeConn) RemoteAddr() net.Addr             { return fakeAddr("remote") }
func (p *pipeConn) SetDeadline(time.Time) error      { return nil }
func (p *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeConn) SetWriteDeadline(time.Time) error { return nil }

type fakeAddr string

func (a fakeAddr) Network() string { return "fake" }
func (a fakeAddr) String() string  { return string(a) }
