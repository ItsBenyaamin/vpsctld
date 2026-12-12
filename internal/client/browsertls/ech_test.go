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

// echStub replaces echLookup and counts calls. Caching/TTL behavior is
// netresolve's (tested there); browsertls only maps results to policy.
type echStub struct {
	mu      sync.Mutex
	lookups int
	cfg     []byte
	err     error
}

func startECHTest(t *testing.T) *echStub {
	t.Helper()
	st := &echStub{}
	oldLookup := echLookup
	echLookup = func(ctx context.Context, name string) ([]byte, time.Duration, error) {
		st.mu.Lock()
		defer st.mu.Unlock()
		st.lookups++
		return st.cfg, time.Minute, st.err
	}
	t.Cleanup(func() { echLookup = oldLookup })
	return st
}

func (s *echStub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookups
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

func TestECHConfigForAutoToleratesLookupError(t *testing.T) {
	st := startECHTest(t)
	st.err = errors.New("doh down")
	cfg, err := ECHConfigFor(context.Background(), "example.com", ECHAuto)
	if err != nil || cfg != nil {
		t.Fatalf("auto with failed lookup = %x/%v, want nil/nil", cfg, err)
	}
	if got := st.count(); got != 1 {
		t.Fatalf("lookups = %d, want 1", got)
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

func TestECHConfigForReturnsConfig(t *testing.T) {
	st := startECHTest(t)
	st.cfg = []byte{1, 2, 3}
	cfg, err := ECHConfigFor(context.Background(), "example.com", ECHAuto)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cfg, st.cfg) {
		t.Fatalf("cfg = %x, want %x", cfg, st.cfg)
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
