//go:build diag

package client

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpscontroller/internal/vault"
)

// TestDiagIdentity: {no-cert, mTLS} × {handshake-only, read} matrix against
// the direct IP, with wall-clock markers for wire-correlation.
func TestDiagIdentity(t *testing.T) {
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
	sum := sha256.Sum256(p.ServerVerifyCA)
	t.Logf("pinned CA pemsha=%s", hex.EncodeToString(sum[:]))

	var cert *tls.Certificate
	for _, withCert := range []bool{false, true} {
		if withCert {
			kp, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
			if err != nil {
				t.Fatal(err)
			}
			cert = &kp
		}
		for _, doRead := range []bool{false, true} {
			cfg, err := clientTLSConfig(p.IdentityHost(), p.ServerVerifyCA, cert, false)
			if err != nil {
				t.Fatal(err)
			}
			d := &tls.Dialer{Config: cfg}
			t0 := time.Now()
			c, err := d.Dial("tcp", p.IP+":19996")
			t.Logf("cert=%v read=%v START %s", withCert, doRead, t0.Format("15:04:05.000"))
			if err != nil {
				t.Logf("cert=%v read=%v dial FAIL after %s: %v", withCert, doRead, time.Since(t0), err)
				continue
			}
			tc := c.(*tls.Conn)
			st := tc.ConnectionState()
			peer := st.PeerCertificates[0]
			fp := sha256.Sum256(peer.Raw)
			t.Logf("cert=%v read=%v HANDSHAKE local=%v remote=%v ver=%x serial=%x fp=%s resumed=%v alpn=%q",
				withCert, doRead, c.LocalAddr(), c.RemoteAddr(), st.Version,
				peer.SerialNumber, hex.EncodeToString(fp[:8]), st.DidResume, st.NegotiatedProtocol)
			if doRead {
				_ = c.SetReadDeadline(time.Now().Add(7 * time.Second))
				buf := make([]byte, 32)
				n, rerr := c.Read(buf)
				t.Logf("cert=%v read=%v READ n=%d err=%v (%s) END %s", withCert, doRead, n, rerr,
					time.Since(t0).Round(time.Millisecond), time.Now().Format("15:04:05.000"))
			} else {
				t.Logf("cert=%v read=%v handshake only OK (%s) END %s", withCert, doRead,
					time.Since(t0).Round(time.Millisecond), time.Now().Format("15:04:05.000"))
			}
			_ = c.Close()
			time.Sleep(300 * time.Millisecond)
		}
	}
}
