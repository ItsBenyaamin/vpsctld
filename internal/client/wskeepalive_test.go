package client

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func startKeepaliveServer(t *testing.T, pong bool, pings *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			OnPingReceived: func(context.Context, []byte) bool {
				pings.Add(1)
				return pong
			},
		})
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			if _, _, err := ws.Read(context.Background()); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func keepaliveClient(t *testing.T, srv *httptest.Server) net.Conn {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	wc, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"),
		&websocket.DialOptions{HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	k := newKeepaliveConn(ctx, websocket.NetConn(ctx, wc, websocket.MessageBinary), wc)
	// Pongs are processed by the client's read loop, which application reads
	// drive. A real session always has one outstanding read.
	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := k.Read(buf); err != nil {
				return
			}
		}
	}()
	return k
}

func withFastKeepalive(t *testing.T, every, timeout time.Duration) {
	t.Helper()
	oldEvery, oldTimeout := wsKeepaliveEvery, wsKeepaliveTimeout
	wsKeepaliveEvery, wsKeepaliveTimeout = every, timeout
	t.Cleanup(func() {
		wsKeepaliveEvery, wsKeepaliveTimeout = oldEvery, oldTimeout
	})
}

func TestWSKeepalivePingsIdleConnection(t *testing.T) {
	withFastKeepalive(t, 20*time.Millisecond, 500*time.Millisecond)
	var pings atomic.Int64
	srv := startKeepaliveServer(t, true, &pings)
	k := keepaliveClient(t, srv)
	defer k.Close()

	deadline := time.Now().Add(2 * time.Second)
	for pings.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no keepalive ping reached the server")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWSKeepaliveStopsOnClose(t *testing.T) {
	withFastKeepalive(t, 20*time.Millisecond, 500*time.Millisecond)
	var pings atomic.Int64
	srv := startKeepaliveServer(t, true, &pings)
	k := keepaliveClient(t, srv)
	kc, ok := k.(*keepaliveConn)
	if !ok {
		t.Fatalf("connection %T is not a keepaliveConn", k)
	}
	if err := k.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case <-kc.stop:
	default:
		t.Fatal("pinger stop channel was not closed")
	}
}

func TestWSKeepaliveFailureDoesNotClose(t *testing.T) {
	// Pings time out (the server never answers), but the stream must stay
	// usable: the failure is logged, never fatal.
	withFastKeepalive(t, 20*time.Millisecond, 30*time.Millisecond)
	var pings atomic.Int64
	srv := startKeepaliveServer(t, false, &pings)
	k := keepaliveClient(t, srv)
	defer k.Close()

	time.Sleep(150 * time.Millisecond)
	if pings.Load() == 0 {
		t.Fatal("server saw no ping attempts")
	}
	_ = k.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := k.Write([]byte("still-alive")); err != nil {
		t.Fatalf("write after failed pings: %v", err)
	}
}
