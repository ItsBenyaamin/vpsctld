package client

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"testing"

	"vpscontroller/internal/vault"
)

// idErr mirrors dialTLS's real wrap shape: ErrServerIdentity with the x509
// cause as %v (the type is NOT in the error chain).
func idErr() error {
	return fmt.Errorf("%w: %v", ErrServerIdentity, x509.UnknownAuthorityError{})
}

// seqConn is a dummy connection for dialAddrs success paths.
type seqConn struct{}

func (seqConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (seqConn) Write(p []byte) (int, error) { return len(p), nil }
func (seqConn) Close() error                { return nil }

func TestDialAddrsContinuesPastDomainIdentity(t *testing.T) {
	p := vault.Profile{Host: "vps.example", IP: "192.0.2.1", ReverseProxy: true}
	var tried []string
	c, err := dialAddrs(context.Background(), p, "", func(_ context.Context, addr string) (io.ReadWriteCloser, error) {
		tried = append(tried, addr)
		if addr == "vps.example" {
			return nil, idErr()
		}
		return seqConn{}, nil
	})
	if err != nil {
		t.Fatalf("err = %v, want success via IP", err)
	}
	if c == nil {
		t.Fatal("conn = nil")
	}
	if len(tried) != 2 || tried[0] != "vps.example" || tried[1] != "192.0.2.1" {
		t.Fatalf("tried = %v, want [vps.example 192.0.2.1]", tried)
	}
}

func TestDialAddrsIdentityAtIPFirstTerminal(t *testing.T) {
	// IP-first order (direct profile, or connect=ip): an identity failure
	// on the first target aborts before the domain is ever dialled — a
	// hijacked direct address must not trigger further probes.
	p := vault.Profile{Host: "vps.example", IP: "192.0.2.1"}
	var tried []string
	_, err := dialAddrs(context.Background(), p, "", func(_ context.Context, addr string) (io.ReadWriteCloser, error) {
		tried = append(tried, addr)
		return nil, idErr()
	})
	if !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("err = %v, want ErrServerIdentity", err)
	}
	if errors.Is(err, ErrServerIdentityDomain) {
		t.Fatalf("err = %v, must not be the Domain flavour at the IP", err)
	}
	if len(tried) != 1 || tried[0] != "192.0.2.1" {
		t.Fatalf("tried = %v, want [192.0.2.1] (IP-first failure aborts)", tried)
	}
}

func TestDialAddrsDomainThenIPIdentityYieldsDomain(t *testing.T) {
	// Domain-first order where BOTH addresses present a foreign cert (a
	// TLS-terminating proxy fronting every address, wsn design §3): the
	// walk surfaces the Domain flavour so failover continues to the
	// independently-authenticated cleartext transports instead of dying
	// on the IP leg.
	p := vault.Profile{Host: "vps.example", IP: "192.0.2.1", ReverseProxy: true}
	var tried []string
	_, err := dialAddrs(context.Background(), p, "", func(_ context.Context, addr string) (io.ReadWriteCloser, error) {
		tried = append(tried, addr)
		return nil, idErr()
	})
	if !errors.Is(err, ErrServerIdentityDomain) {
		t.Fatalf("err = %v, want ErrServerIdentityDomain", err)
	}
	if len(tried) != 2 || tried[0] != "vps.example" || tried[1] != "192.0.2.1" {
		t.Fatalf("tried = %v, want [vps.example 192.0.2.1]", tried)
	}
}

func TestDialAddrsDomainOnlyExhausted(t *testing.T) {
	p := vault.Profile{Host: "vps.example"}
	_, err := dialAddrs(context.Background(), p, "", func(context.Context, string) (io.ReadWriteCloser, error) {
		return nil, idErr()
	})
	if !errors.Is(err, ErrServerIdentity) {
		t.Fatalf("err = %v, want ErrServerIdentity", err)
	}
	if !errors.Is(err, ErrServerIdentityDomain) {
		t.Fatalf("err = %v, want ErrServerIdentityDomain (domain-only exhaustion)", err)
	}
}

func TestIsDefinitiveDomainIdentity(t *testing.T) {
	if !isDefinitive(ErrServerIdentity) {
		t.Fatal("isDefinitive(ErrServerIdentity) = false")
	}
	if isDefinitive(fmt.Errorf("%w: proxy in front", ErrServerIdentityDomain)) {
		t.Fatal("isDefinitive(ErrServerIdentityDomain) = true, want false (cleartext transports remain)")
	}
}

func TestWithFailoverDomainIdentityWalksToWSN(t *testing.T) {
	pairs := dialPairs(vault.Profile{Host: "h.example.com"}, "", "", nil)
	var notices int
	proto, err := withFailover(context.Background(), vault.Profile{Host: "h.example.com"}, pairs, func(string, error, string) {
		notices++
	}, func(_ context.Context, _ vault.Profile, proto string) error {
		if proto == "wsn" {
			return nil
		}
		return fmt.Errorf("%w: proxy in front", ErrServerIdentityDomain)
	})
	if err != nil || proto != "wsn" {
		t.Fatalf("proto=%q err=%v, want wsn/nil", proto, err)
	}
	if notices == 0 {
		t.Fatal("no failover notice fired")
	}
}
