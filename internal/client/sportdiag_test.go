//go:build diag

package client

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpscontroller/internal/vault"
)

// TestDiagSport: dial the direct IP from a fixed source port so the server
// capture can find the flow unambiguously.
func TestDiagSport(t *testing.T) {
	if os.Getenv("VPSCTL_DIAG") == "" || os.Getenv("VPSCTL_DIAG_PW") == "" {
		t.Skip("set VPSCTL_DIAG=1 and VPSCTL_DIAG_PW")
	}
	s, err := vault.Open(filepath.Join(os.Getenv("HOME"), ".config/vpsctl", "vault.vpv"),
		os.Getenv("VPSCTL_DIAG_PW"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, _, err := FindProfile(s.Data(), "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientTLSConfig(p.IdentityHost(), p.ServerVerifyCA, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	la, _ := net.ResolveTCPAddr("tcp", ":40000")
	nd := &net.Dialer{LocalAddr: la, Timeout: 8 * time.Second}
	t0 := time.Now()
	t.Logf("dial START %s sport=40000", t0.Format("15:04:05.000"))
	conn, err := nd.Dial("tcp", p.IP+":19996")
	if err != nil {
		t.Logf("tcp dial FAIL %s (%s): %v", time.Now().Format("15:04:05.000"), time.Since(t0), err)
		return
	}
	t.Logf("tcp connected %s (%s) %v -> %v", time.Now().Format("15:04:05.000"),
		time.Since(t0), conn.LocalAddr(), conn.RemoteAddr())
	tc := tls.Client(conn, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		t.Logf("handshake FAIL %s (%s): %v", time.Now().Format("15:04:05.000"), time.Since(t0), err)
		return
	}
	t.Logf("handshake OK %s (%s)", time.Now().Format("15:04:05.000"), time.Since(t0))
	_ = tc.SetReadDeadline(time.Now().Add(6 * time.Second))
	buf := make([]byte, 32)
	n, rerr := tc.Read(buf)
	t.Logf("READ n=%d err=%v END %s", n, rerr, time.Now().Format("15:04:05.000"))
	_ = tc.Close()
}
