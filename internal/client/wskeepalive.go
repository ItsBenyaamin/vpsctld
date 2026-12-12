package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket"

	"vpscontroller/internal/netresolve"
)

// Cloudflare closes an idle WebSocket after roughly 100 s. The application
// protocol already pings every 15 s during a shell session, but a quiet
// put/get or a suspended TUI can be idle; a control-frame ping keeps the
// carriage alive without touching the application stream (design §6).
var (
	wsKeepaliveEvery   = 30 * time.Second
	wsKeepaliveTimeout = 10 * time.Second
)

// startWSKeepalive pings wc until stop closes or ctx is done. It never closes
// the connection and never reads or writes the application stream.
func startWSKeepalive(ctx context.Context, wc *websocket.Conn, stop <-chan struct{}) {
	every, timeout := wsKeepaliveEvery, wsKeepaliveTimeout
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				pctx, cancel := context.WithTimeout(context.Background(), timeout)
				err := wc.Ping(pctx)
				cancel()
				if err == nil {
					continue
				}
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// A busy read side can make a ping time out even though the
				// connection is healthy: log it, keep the session.
				netresolve.Debugf("ws keepalive ping failed: %v", err)
			}
		}
	}()
}

// keepaliveConn is the net.Conn DialWS returns: it stops the pinger when the
// session closes.
type keepaliveConn struct {
	net.Conn
	stop chan struct{}
	once sync.Once
}

func newKeepaliveConn(ctx context.Context, c net.Conn, wc *websocket.Conn) net.Conn {
	k := &keepaliveConn{Conn: c, stop: make(chan struct{})}
	startWSKeepalive(ctx, wc, k.stop)
	return k
}

func (k *keepaliveConn) Close() error {
	k.once.Do(func() { close(k.stop) })
	return k.Conn.Close()
}
