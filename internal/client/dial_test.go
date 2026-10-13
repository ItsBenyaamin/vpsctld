package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpscontroller/internal/pki"
	"vpscontroller/internal/vault"
)

// The address model (design review 2026-10-11, reworked 2026-10-13): the
// field pin (p.Connect, set by the pair walk) yields exactly one address —
// the other is the next walk group. The connect PARAM reorders but keeps
// both (enroll/setup fallback). Auto: reverse_proxy prefers the domain.
func TestDialTargetsOrdering(t *testing.T) {
	both := vault.Profile{Host: "edge.example.com", IP: "203.0.113.7"}
	cases := []struct {
		name    string
		p       vault.Profile
		connect string
		want    []string
	}{
		{"reverse proxy prefers domain", vault.Profile{Host: both.Host, IP: both.IP, ReverseProxy: true},
			"", []string{"edge.example.com", "203.0.113.7"}},
		{"no reverse proxy prefers ip", vault.Profile{Host: both.Host, IP: both.IP},
			"", []string{"203.0.113.7", "edge.example.com"}},
		{"param domain inverts a no-proxy profile", vault.Profile{Host: both.Host, IP: both.IP},
			"domain", []string{"edge.example.com", "203.0.113.7"}},
		{"param ip inverts a reverse-proxy profile", vault.Profile{Host: both.Host, IP: both.IP, ReverseProxy: true},
			"ip", []string{"203.0.113.7", "edge.example.com"}},
		{"field pin domain yields one address", vault.Profile{Host: both.Host, IP: both.IP, Connect: "domain"},
			"", []string{"edge.example.com"}},
		{"field pin ip yields one address", vault.Profile{Host: both.Host, IP: both.IP, ReverseProxy: true, Connect: "ip"},
			"", []string{"203.0.113.7"}},
		{"ip only yields one target", vault.Profile{IP: "203.0.113.7"},
			"", []string{"203.0.113.7"}},
		{"domain only yields one target", vault.Profile{Host: "edge.example.com"},
			"", []string{"edge.example.com"}},
		// Host and IP identical means there is only one address to try.
		{"host equal to ip collapses to one", vault.Profile{Host: "203.0.113.7", IP: "203.0.113.7", ReverseProxy: true},
			"", []string{"203.0.113.7"}},
		{"empty profile yields no targets", vault.Profile{}, "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := dialTargets(c.p, c.connect)
			if len(got) != len(c.want) {
				t.Fatalf("dialTargets() = %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("dialTargets() = %v, want %v", got, c.want)
				}
			}
		})
	}
}

// The connect parameter (per-invocation) must beat the profile's stored
// Connect, so `vpsctl --connect` on the command line always wins: the
// param takes the reorder branch (both addresses, pinned first).
func TestDialTargetsParameterBeatsProfile(t *testing.T) {
	p := vault.Profile{Host: "edge.example.com", IP: "203.0.113.7", ReverseProxy: true, Connect: "ip"}
	got := dialTargets(p, "domain")
	if len(got) != 2 || got[0] != "edge.example.com" {
		t.Fatalf("parameter lost to profile: got %v, want domain first", got)
	}
}

// TestDialPort: the one-number port model. --port is the app port (bind +
// every dial), except the reverse-proxied DOMAIN — that one address dials
// 443, the proxy's standard port. Host==IP and domain-without-proxy profiles
// never get the shortcut.
func TestDialPort(t *testing.T) {
	cases := []struct {
		name string
		p    vault.Profile
		addr string
		want int
	}{
		{"proxied domain dials 443",
			vault.Profile{Host: "edge.example.com", IP: "203.0.113.7", ReverseProxy: true, Port: 8443},
			"edge.example.com", 443},
		{"proxied domain's IP fallback dials the app port",
			vault.Profile{Host: "edge.example.com", IP: "203.0.113.7", ReverseProxy: true, Port: 8443},
			"203.0.113.7", 8443},
		{"domain without a proxy dials the app port",
			vault.Profile{Host: "edge.example.com", IP: "203.0.113.7", Port: 8443},
			"edge.example.com", 8443},
		{"host equal to ip never gets 443",
			vault.Profile{Host: "203.0.113.7", IP: "203.0.113.7", ReverseProxy: true, Port: 8443},
			"203.0.113.7", 8443},
		{"proxied domain-only profile still dials 443",
			vault.Profile{Host: "edge.example.com", ReverseProxy: true, Port: 8443},
			"edge.example.com", 443},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := dialPort(c.p, c.addr); got != c.want {
				t.Fatalf("dialPort(%q) = %d, want %d", c.addr, got, c.want)
			}
		})
	}
}

// IdentityHost drives the TLS ServerName: the domain when one exists, so a
// client dialing by IP still validates the cert against the domain.
func TestIdentityHost(t *testing.T) {
	if got := (vault.Profile{Host: "edge.example.com", IP: "203.0.113.7"}).IdentityHost(); got != "edge.example.com" {
		t.Fatalf("IdentityHost() = %q, want the domain", got)
	}
	if got := (vault.Profile{IP: "203.0.113.7"}).IdentityHost(); got != "203.0.113.7" {
		t.Fatalf("IdentityHost() = %q, want the ip when there is no domain", got)
	}
}

// TestDialEnrollTimeoutNamesTheDialedAddress: when the first target burns
// the whole deadline (server accepts, then stays silent), the error must
// name the address that actually failed — never the fallback, which only
// "failed" because the budget was already gone. Setup prints
// "contacting <addr>…" first; the timeout error must agree with it.
func TestDialEnrollTimeoutNamesTheDialedAddress(t *testing.T) {
	dir := t.TempDir()
	if err := pki.Init(pki.InitOptions{
		DataDir: dir, Host: "localhost", Passphrase: fixturePass,
		EnrollOut: filepath.Join(dir, "skip.enroll"), Out: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "keys", "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	e := &pki.EnrollFile{
		Version: 1, Host: "localhost", IP: "127.0.0.1", Port: port, UDPPort: port,
		ServerVerifyCA: caPEM, ServerNoisePub: make([]byte, 32), Salt: make([]byte, 32),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err = DialEnroll(ctx, e, "ip")
	if err == nil {
		t.Fatal("silent server must time out")
	}
	if !strings.Contains(err.Error(), "127.0.0.1:") {
		t.Errorf("error must name the dialed address, got: %v", err)
	}
	if strings.Contains(err.Error(), "localhost:") {
		t.Errorf("error must not blame the fallback that only failed after the deadline: %v", err)
	}
}

// foreignTLSListener serves TLS with a self-signed cert for localhost — the
// model of a TLS-terminating proxy's own identity (not our CA). Dialling it
// with an enroll file pinned to another CA fails with UnknownAuthorityError,
// the exact x509 class behind "certificate signed by unknown authority". It
// returns the port and a valid-but-unrelated CA PEM for the enroll file.
func foreignTLSListener(t *testing.T) (int, []byte) {
	t.Helper()
	// selfSigned mints a throwaway self-signed cert; with isCA it returns
	// the PEM (a valid CA that signed nothing here), else the DER + key.
	selfSigned := func(isCA bool) (der []byte, keyPEM []byte) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			DNSNames:              []string{"localhost"},
			IsCA:                  isCA,
			BasicConstraintsValid: isCA,
		}
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		if !isCA {
			ecDER, err := x509.MarshalECPrivateKey(priv)
			if err != nil {
				t.Fatal(err)
			}
			keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
			return der, keyPEM
		}
		return der, nil
	}
	leafDER, leafKeyPEM := selfSigned(false)
	unrelatedDER, _ := selfSigned(true)
	leaf, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		leafKeyPEM,
	)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	caCert, err := x509.ParseCertificate(unrelatedDER)
	if err != nil {
		t.Fatal(err)
	}
	return ln.Addr().(*net.TCPAddr).Port,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
}

// TestDialEnrollBothIdentityYieldsDomain: both addresses present a foreign
// cert (terminator fronting everything) — the walk must surface the Domain
// flavour so Enroll falls back to wsn, not die terminal on the IP leg.
func TestDialEnrollBothIdentityYieldsDomain(t *testing.T) {
	port, caPEM := foreignTLSListener(t)
	e := &pki.EnrollFile{
		Version: 1, Host: "localhost", IP: "127.0.0.1", Port: port, UDPPort: port,
		ServerVerifyCA: caPEM,
		ServerNoisePub: make([]byte, 32), Salt: make([]byte, 32),
	}
	_, err := DialEnroll(context.Background(), e, "domain")
	if !errors.Is(err, ErrServerIdentityDomain) {
		t.Fatalf("err = %v, want ErrServerIdentityDomain", err)
	}
}

// TestDialEnrollIdentityAtIPFirstTerminal: ip-pinned order fails on the
// first (IP) target and never dials the domain — locked posture.
func TestDialEnrollIdentityAtIPFirstTerminal(t *testing.T) {
	port, caPEM := foreignTLSListener(t)
	e := &pki.EnrollFile{
		Version: 1, Host: "localhost", IP: "127.0.0.1", Port: port, UDPPort: port,
		ServerVerifyCA: caPEM,
		ServerNoisePub: make([]byte, 32), Salt: make([]byte, 32),
	}
	_, err := DialEnroll(context.Background(), e, "ip")
	if !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("err = %v, want ErrServerIdentity", err)
	}
	if errors.Is(err, ErrServerIdentityDomain) {
		t.Fatalf("err = %v, must not be the Domain flavour on ip pin", err)
	}
}
