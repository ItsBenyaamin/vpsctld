package client

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
	"vpscontroller/internal/vault"
)

// diagEnroll loads bin/remote.client.enroll (read-only) — the real deployed
// server's dial targets. Opt-in: VPSCTL_DIAG=1.
func diagEnroll(t *testing.T) *pki.EnrollFile {
	t.Helper()
	if os.Getenv("VPSCTL_DIAG") == "" {
		t.Skip("set VPSCTL_DIAG=1 to run")
	}
	raw, err := os.ReadFile(enrollPathFor(t))
	if err != nil {
		t.Fatalf("read enroll: %v", err)
	}
	tmp := filepath.Join(t.TempDir(), "remote.client.enroll")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := pki.ReadEnrollFile(tmp, os.Getenv("VPSCTL_DIAG_PW"))
	if err != nil {
		t.Fatalf("parse enroll: %v", err)
	}
	// VPSCTL_DIAG_PROXY=ip:port routes the dial through a recording proxy.
	if addr := os.Getenv("VPSCTL_DIAG_PROXY"); addr != "" {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("VPSCTL_DIAG_PROXY: %v", err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatalf("VPSCTL_DIAG_PROXY port: %v", err)
		}
		e.IP, e.Port = host, port
	}
	return e
}

// enrollPathFor lets VPSCTL_DIAG_ENROLL point at another enroll file (e.g.
// a local vpsctld fixture).
func enrollPathFor(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("VPSCTL_DIAG_ENROLL"); p != "" {
		return p
	}
	return filepath.Join("..", "..", "bin", "remote.client.enroll")
}

// TestDiagRemoteTLS dials the REAL deployed server (read-only: one TLS
// handshake + branch magic + challenge read) to diagnose client-only
// failures. Skipped without VPSCTL_DIAG=1.
func TestDiagRemoteTLS(t *testing.T) {
	e := diagEnroll(t)
	t.Logf("target %s:%d (ip), serverName=%s reverseProxy=%v", e.IP, e.Port, e.Host, e.ReverseProxy)

	// devCertPEM/devKeyPEM are empty placeholders: this dials WITHOUT a
	// client certificate unless the operator fills them in.
	cert, err := tls.X509KeyPair([]byte(devCertPEM), []byte(devKeyPEM))
	certPtr := &cert
	if err != nil {
		t.Logf("no client cert (%v) — dialing without one", err)
		certPtr = nil
	}

	// Same construction as dialTLS (dial.go).
	start := time.Now()
	conn, err := dialTLS(t.Context(), tlsDialOptions{address: e.IP, serverName: e.Host, port: e.Port, verifyCA: e.ServerVerifyCA, cert: certPtr})
	if err != nil {
		t.Fatalf("dialTLS: %v (after %s)", err, time.Since(start))
	}
	defer conn.Close()
	t.Logf("handshake + magic ok in %s", time.Since(start))

	tc, ok := conn.(*tls.Conn)
	if !ok {
		t.Fatalf("conn is %T, want *tls.Conn", conn)
	}
	st := tc.ConnectionState()
	t.Logf("state: version=%#x cipher=%#x alpn=%q resumed=%v",
		st.Version, st.CipherSuite, st.NegotiatedProtocol, st.DidResume)

	_ = tc.SetReadDeadline(time.Now().Add(10 * time.Second))
	typ, payload, err := protocol.ReadFrame(conn)
	if err != nil {
		t.Fatalf("challenge read: %v", err)
	}
	t.Logf("challenge frame: type=%#x len=%d", byte(typ), len(payload))
}

// TestDiagLadder walks the full canonical transport ladder against the REAL
// server with a client certificate present (self-signed, untrusted by the
// server) and a wrong verifier. Only the error CLASS per proto matters:
//
//   - "remote error: tls: certificate rejected" → TLS machinery works,
//     the server rejects our cert properly (no MAC).
//   - "auth rejected"-class → transport + challenge + frames all worked.
//   - "tls: bad record MAC" → reproduced the reported bug.
//
// Skipped without VPSCTL_DIAG=1.
func TestDiagLadder(t *testing.T) {
	e := diagEnroll(t)
	p := diagProfile(t, e)
	verifier := auth.KDF("wrong-passphrase", e.Salt)

	for _, proto := range []string{"tcp", "ws", "grpc", "wsn", "http"} {
		proto := proto
		t.Run(proto, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			op, err := freshOpID()
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			code, acked, err := protoFns[proto](ctx, p, verifier, op, "true", io.Discard)
			t.Logf("%-5s code=%d acked=%v err=%v (after %s)", proto, code, acked, err, time.Since(start))
		})
	}
}

// diagProfile builds a usable-but-unauthorized profile from the enroll file:
// fresh self-signed device cert (client cert present), fresh noise static,
// wrong passphrase. Connect pins the IP leg (matches the reported failure).
func diagProfile(t *testing.T, e *pki.EnrollFile) vault.Profile {
	t.Helper()
	certPEM, keyPEM := diagDeviceCert(t)
	noiseKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return vault.Profile{
		Host:            e.Host,
		IP:              e.IP,
		ReverseProxy:    e.ReverseProxy,
		Port:            e.Port,
		ServerVerifyCA:  e.ServerVerifyCA,
		DeviceCert:      certPEM,
		DeviceKey:       keyPEM,
		NoiseClientPriv: noiseKey.Bytes(),
		NoiseServerPub:  e.ServerNoisePub,
		Salt:            e.Salt,
		Connect:         "ip",
	}
}

// diagDeviceCert mints a throwaway self-signed client cert (parses like a
// real one; the server will reject it as untrusted — that's the point).
func diagDeviceCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vpsctl-diag"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

const (
	devCertPEM = ""
	devKeyPEM  = ""
)

// TestDiagCertRequest logs what the REAL server asks for in its
// CertificateRequest and whether our untrusted cert would be sent:
//   - AcceptableCAs empty  → Go sends the cert → server rejects → alert path.
//   - AcceptableCAs has CA → cert filtered → empty Certificate → clean path.
func TestDiagCertRequest(t *testing.T) {
	e := diagEnroll(t)
	certPEM, keyPEM := diagDeviceCert(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientTLSConfig(e.Host, e.ServerVerifyCA, &cert, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		t.Logf("CertificateRequest: acceptableCAs=%d", len(cri.AcceptableCAs))
		for i, ca := range cri.AcceptableCAs {
			t.Logf("  ca[%d]=% x", i, ca)
		}
		sup := cri.SupportsCertificate(&cert)
		t.Logf("SupportsCertificate(untrusted)=%v", sup)
		if sup != nil {
			return new(tls.Certificate), nil // mimic Go's filter
		}
		return &cert, nil
	}
	d := &tls.Dialer{Config: cfg}
	start := time.Now()
	c, err := d.DialContext(t.Context(), "tcp", net.JoinHostPort(e.IP, strconv.Itoa(e.Port)))
	if err != nil {
		t.Fatalf("dial: %v (after %s)", err, time.Since(start))
	}
	tc := c.(*tls.Conn)
	defer c.Close()
	t.Logf("handshake ok in %s; writing magic", time.Since(start))
	if _, err := tc.Write([]byte("VPSCT\x01")); err != nil {
		t.Fatalf("magic: %v", err)
	}
	_ = tc.SetReadDeadline(time.Now().Add(8 * time.Second))
	buf := make([]byte, 64)
	n, err := tc.Read(buf)
	t.Logf("first read n=%d err=%v (after %s)", n, err, time.Since(start))
}

// TestDiagFullFlow runs the complete tcp flow (magic → challenge → response →
// hello → await) against the REAL server twice: with and without a client
// certificate in the TLS config. Python/OpenSSL gets a clean TypeError in
// ~200ms; this isolates whether the Go stall depends on cert config.
func TestDiagFullFlow(t *testing.T) {
	e := diagEnroll(t)
	for _, withCert := range []bool{false, true} {
		withCert := withCert
		t.Run(map[bool]string{false: "nocert", true: "cert"}[withCert], func(t *testing.T) {
			var certPtr *tls.Certificate
			if withCert {
				certPEM, keyPEM := diagDeviceCert(t)
				cert, err := tls.X509KeyPair(certPEM, keyPEM)
				if err != nil {
					t.Fatal(err)
				}
				certPtr = &cert
			}
			verifier := auth.KDF("wrong-passphrase", e.Salt)
			start := time.Now()
			conn, err := dialTLS(t.Context(), tlsDialOptions{address: e.IP, serverName: e.Host, port: e.Port, verifyCA: e.ServerVerifyCA, cert: certPtr})
			if err != nil {
				t.Fatalf("dialTLS: %v (after %s)", err, time.Since(start))
			}
			defer conn.Close()
			t.Logf("handshake ok at %s", time.Since(start))
			// dialTLS already wrote branchMagic — do NOT write it again.
			_ = conn.(*tls.Conn).SetReadDeadline(time.Now().Add(8 * time.Second))
			typ, nonce, err := protocol.ReadFrame(conn)
			if err != nil {
				t.Fatalf("challenge: %v (after %s)", err, time.Since(start))
			}
			t.Logf("challenge type=%#x at %s", byte(typ), time.Since(start))
			if err := protocol.WriteFrame(conn, protocol.TypeResponse, auth.Response(verifier, nonce)); err != nil {
				t.Fatalf("response write: %v", err)
			}
			op, err := freshOpID()
			if err != nil {
				t.Fatal(err)
			}
			if err := protocol.WriteFrame(conn, protocol.TypeHello, mustJSON(t, protocol.Hello{
				Session: "run", OpID: op, Ts: time.Now().Unix(), Cmd: "true",
			})); err != nil {
				t.Fatalf("hello write: %v", err)
			}
			t.Logf("response+hello sent at %s", time.Since(start))
			typ, payload, err := protocol.ReadFrame(conn)
			if err != nil {
				t.Fatalf("await: %v (after %s)", err, time.Since(start))
			}
			t.Logf("reply type=%#x len=%d payload=%.100q at %s", byte(typ), len(payload), payload, time.Since(start))
		})
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDiagVaultProfile dials the real server with the REAL vault profile
// (pinned CA + device cert + passphrase) — one attempt per proto, no retry
// ladder. Opt-in: VPSCTL_DIAG=1 VPSCTL_DIAG_PW=<vault password>.
func TestDiagVaultProfile(t *testing.T) {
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
	verifier := auth.KDF(string(p.Passphrase), p.Salt)
	t.Logf("profile host=%q ip=%q port=%d reverseProxy=%v connect=%q",
		p.Host, p.IP, p.Port, p.ReverseProxy, p.Connect)

	for _, connect := range []string{"ip", "domain"} {
		for _, proto := range []string{"tcp", "ws", "grpc", "wsn"} {
			p2 := p
			p2.Connect = connect
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			op, err := freshOpID()
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			code, acked, err := protoFns[proto](ctx, p2, verifier, op, "true", io.Discard)
			cancel()
			t.Logf("%-6s %-4s code=%d acked=%v err=%v (%s)", connect, proto, code, acked, err, time.Since(start).Round(time.Millisecond))
		}
	}
}

// TestDiagLadderSplit times the ladder's exact tcp dial separately from the
// first-frame read to locate where the 5.4s + MAC appear.
func TestDiagLadderSplit(t *testing.T) {
	e := diagEnroll(t)
	p := diagProfile(t, e)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	start := time.Now()
	conn, err := protoDials["tcp"](ctx, p)
	t.Logf("dial took %s err=%v", time.Since(start), err)
	if err != nil {
		return
	}
	defer conn.Close()

	start = time.Now()
	_ = conn.(interface{ SetReadDeadline(time.Time) error }).(interface{}).(interface{})
	type deadliner interface{ SetReadDeadline(time.Time) error }
	if d, ok := conn.(deadliner); ok {
		_ = d.SetReadDeadline(time.Now().Add(8 * time.Second))
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	t.Logf("first read n=%d err=%v (after dial: %s)", n, err, time.Since(start))
}
