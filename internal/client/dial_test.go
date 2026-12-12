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
	"strconv"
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

// A dial pin is the strongest instruction: it names exactly one address, so
// the walk must not append the profile's own domain/IP as an in-dial
// fallback. The cert identity stays the domain (dialServerName), and a bare
// address dials 443 (the proxy/origin door the pin exists to reach).
func TestDialTargetsHonorsDialPin(t *testing.T) {
	base := vault.Profile{
		Host: "edge.example.com", IP: "203.0.113.7",
		ReverseProxy: true, Port: 8443,
	}
	pins := []struct {
		name  string
		apply func(*vault.Profile)
		host  string
		port  int
	}{
		{"session pin", func(p *vault.Profile) { p.ConnectDialHost = "198.51.100.9" }, "198.51.100.9", 443},
		{"stored override", func(p *vault.Profile) { p.DialHostOverride = "198.51.100.9" }, "198.51.100.9", 443},
		{"pin with explicit port", func(p *vault.Profile) { p.ConnectDialHost = "198.51.100.9:19996" }, "198.51.100.9", 19996},
		{"pin by hostname", func(p *vault.Profile) { p.ConnectDialHost = "vps.internal" }, "vps.internal", 443},
	}
	for _, c := range pins {
		t.Run(c.name, func(t *testing.T) {
			p := base
			c.apply(&p)
			got := dialTargets(p, "")
			if len(got) != 1 || got[0] != c.host {
				t.Fatalf("dialTargets() = %v, want exactly [%s]", got, c.host)
			}
			if n := dialPort(p, got[0]); n != c.port {
				t.Fatalf("dialPort(%q) = %d, want %d", got[0], n, c.port)
			}
			if sn := dialServerName(p, got[0]); sn != "edge.example.com" {
				t.Fatalf("dialServerName() = %q, want the enrolled domain", sn)
			}
			if trustSystemFor(p, got[0]) {
				t.Fatal("a dial pin must never widen TLS to system roots")
			}
		})
	}
}

// The session pin (--dial-host) must beat the stored override for that
// invocation, and both must beat the Connect preference.
func TestDialPinPrecedence(t *testing.T) {
	p := vault.Profile{
		Host: "edge.example.com", IP: "203.0.113.7",
		DialHostOverride: "198.51.100.9", ConnectDialHost: "198.51.100.10", Connect: "ip",
	}
	if got := p.DialHost(); got != "198.51.100.10" {
		t.Fatalf("DialHost() = %q, want the session pin", got)
	}
	if got := p.DialPin(); got != "198.51.100.10" {
		t.Fatalf("DialPin() = %q, want the session pin", got)
	}
	p.ConnectDialHost = ""
	if got := p.DialHost(); got != "198.51.100.9" {
		t.Fatalf("DialHost() = %q, want the stored override", got)
	}
	p.DialHostOverride = ""
	if got := p.DialHost(); got != "203.0.113.7" {
		t.Fatalf("DialHost() = %q, want the Connect ip pin", got)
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
		Version: 1, Host: "localhost", IP: "127.0.0.1", Port: port,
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
		Version: 1, Host: "localhost", IP: "127.0.0.1", Port: port,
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
		Version: 1, Host: "localhost", IP: "127.0.0.1", Port: port,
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

// v4Addr: literals and names without an A record pass through; a name with
// one collapses to its first A record so a broken v6 route cannot blackhole
// the dial (TLS ServerName still carries the identity).
func TestV4Addr(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"ipv4 literal", "192.0.2.1", "192.0.2.1"},
		{"ipv6 literal", "2001:db8::1", "2001:db8::1"},
		{"localhost resolves v4", "localhost", "127.0.0.1"},
		{"no a record passes through", "no-such-host.invalid", "no-such-host.invalid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := v4Addr(c.in); got != c.want {
				t.Fatalf("v4Addr(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// signedTLSListener serves TLS with a leaf for "localhost" signed by a
// throwaway CA and returns that CA's PEM plus an unrelated second CA — the
// pair needed to probe trust modes.
func signedTLSListener(t *testing.T) (port int, goodCA, wrongCA []byte) {
	t.Helper()
	mintCA := func() (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, priv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	ca, caKey, caPEM := mintCA()
	wrong, _, wrongPEM := mintCA()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}),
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
			go func() { _, _ = io.Copy(io.Discard, c); _ = c.Close() }()
		}
	}()
	_ = wrong // used via wrongPEM
	return ln.Addr().(*net.TCPAddr).Port, caPEM, wrongPEM
}

// S1: trustSystemFor is now ONLY the wsn (Noise-carried) widening
// predicate. A direct-domain profile must not trust public roots just
// because the dial target is a DNS name; only ReverseProxy profiles
// (the enrollment-time opt-in) may widen, and only on the domain leg.
// TLS-carried transports (tcp/ws/grpc, enroll included) never consume
// this — they pass trustSystem=false at their dial sites and stay
// pinned to ServerVerifyCA, so a TLS-terminating front fails identity
// there and the walk falls back to wsn, whose pinned Noise static — not
// TLS — authenticates the origin.
func TestTrustSystemOnlyForReverseProxy(t *testing.T) {
	p := vault.Profile{Host: "vpn.example.com", IP: "203.0.113.10"}
	if trustSystemFor(p, p.Host) {
		t.Fatal("direct-domain profile must pin only the enrolled CA")
	}
	p.ReverseProxy = true
	if !trustSystemFor(p, p.Host) {
		t.Fatal("reverse-proxy profile must accept the public front cert (wsn leg)")
	}
	if trustSystemFor(p, p.IP) {
		t.Fatal("IP leg must always stay pinned-only")
	}
	// A dial pin never widens, even for wsn.
	p.DialHostOverride = "198.51.100.9"
	if trustSystemFor(p, p.Host) {
		t.Fatal("dial-pinned profile must never widen to system roots")
	}
}

// Trust matrix: the pin is authoritative in both modes (pinned CA accepted,
// foreign CA rejected — the system pool must not weaken identity), and
// trustSystem additionally merges the OS roots so a proxy's publicly-
// trusted cert can pass on the domain leg. Only Noise-carried (wsn) dials
// pass trustSystem=true (S1); TLS-carried dials always pass false and are
// covered by the pin-only rows here.
func TestClientTLSConfigTrustSystem(t *testing.T) {
	port, goodCA, wrongCA := signedTLSListener(t)

	handshake := func(t *testing.T, pin []byte, trustSystem bool) error {
		t.Helper()
		cfg, err := clientTLSConfig("localhost", pin, nil, trustSystem)
		if err != nil {
			return err
		}
		c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), cfg)
		if err != nil {
			return err
		}
		return c.Close()
	}
	for _, c := range []struct {
		name        string
		pin         []byte
		trustSystem bool
		wantOK      bool
	}{
		{"pin accepted, pin-only", goodCA, false, true},
		{"pin accepted, system mode", goodCA, true, true},
		{"foreign CA rejected, pin-only", wrongCA, false, false},
		{"foreign CA rejected, system mode", wrongCA, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := handshake(t, c.pin, c.trustSystem)
			if c.wantOK && err != nil {
				t.Fatalf("handshake: %v, want ok", err)
			}
			if !c.wantOK {
				var ua x509.UnknownAuthorityError
				if !errors.As(err, &ua) {
					t.Fatalf("err = %v, want UnknownAuthorityError", err)
				}
			}
		})
	}

	// The system-mode pool must carry more roots than the pin-only pool —
	// proof the OS roots were merged (skipped if the env has no system pool).
	if sys, err := x509.SystemCertPool(); err == nil && sys != nil && len(sys.Subjects()) > 0 {
		pinOnly, _ := clientTLSConfig("localhost", goodCA, nil, false)
		systemy, _ := clientTLSConfig("localhost", goodCA, nil, true)
		if n, m := len(systemy.RootCAs.Subjects()), len(pinOnly.RootCAs.Subjects()); n <= m {
			t.Fatalf("system-mode pool has %d roots, pin-only %d — OS roots not merged", n, m)
		}
	}
}

// A dial (connect + TLS handshake) is bounded by attemptTimeout: a server
// that accepts and then goes silent fails fast, so the failover walk moves
// on instead of hanging (the blackholed-path case). The returned conn is
// not ctx-bound, so a successful dial is unaffected.
func TestDialTLSAttemptTimeout(t *testing.T) {
	old := attemptTimeout
	attemptTimeout = 80 * time.Millisecond
	t.Cleanup(func() { attemptTimeout = old })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			held = append(held, c) // accept, then say nothing
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	start := time.Now()
	_, err = dialTLS(context.Background(), tlsDialOptions{address: "127.0.0.1", serverName: "localhost", port: port})
	if err == nil {
		t.Fatal("silent server must time out")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("err = %v, want a timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("dial took %s — attemptTimeout not applied", elapsed)
	}
}

// TestDialServerName: every leg sends the enrolled domain as SNI, even when
// the TCP target is the bare IP. A ClientHello with no SNI (or an IP-literal
// one) is dropped by DPI on a non-standard port, while the domain SNI passes
// and the pinned CA still verifies the same identity.
func TestDialServerName(t *testing.T) {
	p := vault.Profile{Host: "h.example.com", IP: "10.0.0.1"}
	if got := dialServerName(p, p.IP); got != p.Host {
		t.Fatalf("dialServerName(ip) = %q, want %q (domain SNI)", got, p.Host)
	}
	if got := dialServerName(p, p.Host); got != p.Host {
		t.Fatalf("dialServerName(domain) = %q, want %q", got, p.Host)
	}
	bare := vault.Profile{IP: "10.0.0.1"}
	if got := dialServerName(bare, bare.IP); got != bare.IP {
		t.Fatalf("dialServerName(bare ip) = %q, want %q", got, bare.IP)
	}
}

// A pin on 443 is the HTTPS/proxy door: the walk must order wsn first (its
// Noise frames ride through an HTTP front) and drop raw tcp, exactly as the
// reverse-proxied domain leg does. A pin on a custom port is a direct daemon
// and keeps the normal tcp-first order.
func TestDialPairsPinnedProxyPort(t *testing.T) {
	p := vault.Profile{
		Host: "edge.example.com", IP: "203.0.113.7", Port: 8443,
		ConnectDialHost: "198.51.100.9",
	}
	pairs := dialPairs(p, "", "", nil)
	if len(pairs) == 0 {
		t.Fatal("no pairs")
	}
	if pairs[0].Addr != "198.51.100.9" || pairs[0].Proto != "wsn" {
		t.Fatalf("first pair = %+v, want wsn on the pinned address", pairs[0])
	}
	for _, pr := range pairs {
		if pr.Proto == "tcp" {
			t.Fatalf("raw tcp kept on a 443 pin: %+v", pairs)
		}
	}

	p.ConnectDialHost = "198.51.100.9:8443"
	pairs = dialPairs(p, "", "", nil)
	if len(pairs) == 0 || pairs[0].Proto != "tcp" {
		t.Fatalf("custom-port pin lost the tcp-first order: %+v", pairs)
	}
}

// An explicit --connect must not be silently overridden by a pin left on the
// profile: the flag is this run's choice. A session --dial-host still wins.
func TestConnectParamSuppressesStoredPin(t *testing.T) {
	p := vault.Profile{
		Host: "edge.example.com", IP: "203.0.113.7", ReverseProxy: true,
		Port: 8443, DialHostOverride: "198.51.100.9",
	}
	if got := dialTargets(p, "ip"); len(got) != 2 || got[0] != "203.0.113.7" {
		t.Fatalf("--connect ip lost to the stored pin: %v", got)
	}
	if got := dialPort(p.ApplyConnect("ip"), "203.0.113.7"); got != 8443 {
		t.Fatalf("port = %d, want the app port 8443 on the IP leg", got)
	}
	p.ConnectDialHost = "198.51.100.10"
	if got := dialTargets(p, "ip"); len(got) != 1 || got[0] != "198.51.100.10" {
		t.Fatalf("--dial-host lost to --connect: %v", got)
	}
}
