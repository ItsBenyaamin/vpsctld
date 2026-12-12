package browsertls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// testCert returns a self-signed certificate valid for localhost and
// 127.0.0.1, and a pool that trusts it.
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

// startTLSServer accepts TLS 1.3 with http/1.1 and reports the SNI and the
// negotiated ALPN on channels, so the test never races the server goroutine.
func startTLSServer(t *testing.T, cert tls.Certificate) (addr string, sni <-chan string, alpn <-chan string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sniCh := make(chan string, 8)
	alpnCh := make(chan string, 8)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sniCh <- hello.ServerName
			return nil, nil
		},
	}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				c := tls.Server(raw, cfg)
				if err := c.Handshake(); err != nil {
					return
				}
				alpnCh <- c.ConnectionState().NegotiatedProtocol
				// Keep the connection open until the client closes it.
				buf := make([]byte, 1)
				_, _ = raw.Read(buf)
			}()
		}
	}()
	return ln.Addr().String(), sniCh, alpnCh, func() { _ = ln.Close() }
}

func TestDialBrowserHandshake(t *testing.T) {
	cert, pool := testCert(t)
	addr, sni, alpn, stop := startTLSServer(t, cert)
	defer stop()

	conn, err := Dial(context.Background(), "tcp", addr, Config{ServerName: "localhost", RootCAs: pool})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if got := <-sni; got != "localhost" {
		t.Fatalf("server saw SNI %q, want localhost", got)
	}
	if got := <-alpn; got != "http/1.1" {
		t.Fatalf("negotiated ALPN %q, want http/1.1", got)
	}
}

func TestDialIdentityErrorIsTerminal(t *testing.T) {
	cert, pool := testCert(t)
	addr, _, _, stop := startTLSServer(t, cert)
	defer stop()

	_, err := Dial(context.Background(), "tcp", addr, Config{ServerName: "other.test", RootCAs: pool})
	if err == nil {
		t.Fatal("Dial succeeded with a mismatched identity")
	}
	if !IsIdentityError(err) {
		t.Fatalf("error %v is not an identity error", err)
	}
}

func TestDialFallsBackToNative(t *testing.T) {
	cert, pool := testCert(t)
	addr, _, alpn, stop := startTLSServer(t, cert)
	defer stop()

	orig := browserHandshakeFn
	browserHandshakeFn = func(ctx context.Context, raw net.Conn, cfg Config, ech []byte) (*utls.UConn, error) {
		return nil, errors.New("synthetic browser failure")
	}
	t.Cleanup(func() { browserHandshakeFn = orig })

	conn, err := Dial(context.Background(), "tcp", addr, Config{ServerName: "localhost", RootCAs: pool})
	if err != nil {
		t.Fatalf("native fallback failed: %v", err)
	}
	defer conn.Close()
	if got := <-alpn; got != "http/1.1" {
		t.Fatalf("fallback ALPN %q, want http/1.1", got)
	}
}
