// Package client implements the vpsctl transport clients: TLS dial with the
// raw-branch magic, challenge response, enrollment, run and shell.
package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"

	"vpscontroller/internal/pki"
	"vpscontroller/internal/vault"
)

// branchMagic classifies the raw TCP branch immediately after the TLS
// handshake (spec §5.5, M5): the client writes it before anything else.
var branchMagic = []byte("VPSCT\x01")

// ErrServerIdentity is the never-retry class (spec §7): wrong host or not
// our CA. It is never retried and never fails over.
//
//nolint:staticcheck // ST1005: spec §7 fixes this stable message verbatim, period included.
var ErrServerIdentity = errors.New("server identity check FAILED — wrong host or not our CA. Not retrying.")

// ErrServerIdentityDomain is ErrServerIdentity when the failure happened on
// the enrolled DOMAIN and no other target remains: the name may sit behind
// a TLS-terminating proxy (Cloudflare, nginx proxy_pass), so the failover
// walk continues to the remaining transports — including cleartext wsn/http
// (wsn design §3). Identity failure at the IP stays plain ErrServerIdentity
// (terminal).
var ErrServerIdentityDomain = fmt.Errorf("identity check failed on the domain (a TLS-terminating proxy may be in front): %w", ErrServerIdentity)

// Dial opens a mTLS connection to the profile and writes the branch magic.
// Identity failures wrap ErrServerIdentity. It tries the preferred address
// first, then the other (see dialTargets).
func Dial(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
	return DialConnect(ctx, p, "")
}

// DialConnect is Dial with an explicit address pin ("ip", "domain", or ""
// for the profile's preference).
func DialConnect(ctx context.Context, p vault.Profile, connect string) (io.ReadWriteCloser, error) {
	cert, err := tls.X509KeyPair(p.DeviceCert, p.DeviceKey)
	if err != nil {
		return nil, fmt.Errorf("device keypair: %w", err)
	}
	return dialAddrs(ctx, p, connect, func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		lg := legFor(p, addr)
		return dialTLS(ctx, tlsDialOptions{
			address:    lg.Addr,
			serverName: lg.ServerName,
			port:       lg.Port,
			verifyCA:   p.ServerVerifyCA,
			cert:       &cert,
			// Pinned CA only (S1): this TLS carries the session itself,
			// so a TLS-terminating front must fail identity here (the
			// walk then falls back to wsn, whose Noise pin is unaffected
			// by the front). Widening to system roots would let any
			// public-cert holder for the domain impersonate the server.
			trustSystem: false,
		})
	})
}

// dialAddrs walks the profile's dial targets through try once each and
// returns the first successful connection. An identity error at the IP (or
// the single shared address) stops the walk (wrong host / foreign CA —
// never retried, never failed over, spec §7) — UNLESS the domain already
// failed identity earlier in the same walk: then the whole front is foreign
// (a TLS-terminating proxy fronting every address, wsn design §3), so the
// walk surfaces ErrServerIdentityDomain and failover continues to the
// independently-authenticated cleartext transports. At the DOMAIN it keeps
// walking: the name may sit behind a TLS-terminating proxy while the direct
// IP is still genuine (wsn design §3); exhaustion there surfaces
// ErrServerIdentityDomain so failover continues to cleartext transports.
// Any other error falls through to the next address. With no second address
// it surfaces the cause directly.
func dialAddrs(ctx context.Context, p vault.Profile, connect string,
	try func(ctx context.Context, addr string) (io.ReadWriteCloser, error)) (io.ReadWriteCloser, error) {
	p = p.ApplyConnect(connect)
	if err := ValidateProfileDial(p); err != nil {
		return nil, err
	}
	targets := dialTargets(p, connect)
	var tried []cause
	var last error
	var identityOnDomain bool
	var domainIdentityFailed bool // sticky: set on any domain identity failure
	for _, addr := range targets {
		c, err := try(ctx, addr)
		if err == nil {
			return c, nil
		}
		last = err
		// Label by address: a cause like "tls: bad record MAC" or a grpc
		// deadline says nothing about WHICH leg it came from, and a walk
		// failure has to name both legs to be diagnosable.
		tried = append(tried, cause{label: addr, err: err})
		// dialTLS/DialWS wrap genuine identity failures with
		// ErrServerIdentity (the x509 type itself is not in the chain —
		// %v — so errors.Is is the reliable check).
		if errors.Is(err, ErrServerIdentity) || isIdentityError(err) {
			// At the domain, keep walking: the direct IP may still be
			// genuine (wsn design §3).
			if addr == p.Host && addr != p.IP {
				domainIdentityFailed = true
				identityOnDomain = true
				continue
			}
			// At the IP (or the single shared address) identity is
			// terminal — unless the domain already failed identity in
			// this walk, which means the whole front is foreign.
			if domainIdentityFailed {
				return nil, ErrServerIdentityDomain
			}
			if errors.Is(err, ErrServerIdentity) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %w", ErrServerIdentity, err)
		}
		identityOnDomain = false // a transport failure re-classes the last error
	}
	if last == nil {
		return nil, errors.New("profile has no dial address")
	}
	if identityOnDomain {
		// Plain sentinel: the per-transport cause is already visible in
		// the failover notice chain, and re-wrapping it doubles the
		// already-long identity message.
		return nil, ErrServerIdentityDomain
	}
	return nil, collapse(tried)
}

// DialEnroll opens the bootstrap path: same TLS, but WITHOUT a client
// certificate (the device has none yet — spec §5.3). Authorization happens
// later at the application layer (passphrase challenge + enroll Hello).
// serverName is the cert identity (domain if the enroll file has one, else
// the IP); it dials the preferred address and falls back to the other.
func DialEnroll(ctx context.Context, e *pki.EnrollFile, connect string) (io.ReadWriteCloser, error) {
	identity := e.Host
	if identity == "" {
		identity = e.IP
	}
	// The enroll file is not a profile yet, so build a throwaway one just
	// for target ordering — same preference + fallback rules either way.
	eph := vault.Profile{Host: e.Host, IP: e.IP, ReverseProxy: e.ReverseProxy, Port: e.Port, Connect: connect}
	targets := dialTargets(eph, connect)
	var last error
	var lastAddr string
	var identityOnDomain bool
	var domainIdentityFailed bool // sticky: set on any domain identity failure
	for _, addr := range targets {
		lg := legFor(eph, addr)
		// The enroll file's cert identity is the enrolled host when it has
		// one (both legs verify the same name) — override the leg's per-address
		// choice, which exists for profile dials that match SAN to address.
		lg.ServerName = identity
		port := lg.Port
		debugf("enroll dial %s:%d identity=%s", lg.Addr, port, identity)
		c, err := dialTLS(ctx, tlsDialOptions{
			address:    lg.Addr,
			serverName: lg.ServerName,
			port:       lg.Port,
			verifyCA:   e.ServerVerifyCA,
			// Pinned CA only (S1), same reasoning as DialConnect: the
			// enroll TLS path authenticates by this pin; Enroll falls
			// back to wsn enroll on a domain identity failure.
			trustSystem: false,
		})
		if err == nil {
			debugf("enroll dial %s:%d ok", addr, port)
			return c, nil
		}
		debugf("enroll dial %s:%d failed: %v", addr, port, err)
		last, lastAddr = err, addr
		if errors.Is(err, ErrServerIdentity) || isIdentityError(err) {
			// Same rule as dialAddrs (wsn design §3): terminal at the IP
			// (or the shared single address) — unless the domain already
			// failed identity in this walk, meaning the whole front is
			// foreign (terminating proxy): surface Domain so Enroll falls
			// back to wsn. At the domain keep walking and, on exhaustion,
			// let Enroll fall back to wsn.
			if addr == e.Host && addr != e.IP {
				domainIdentityFailed = true
				identityOnDomain = true
				continue
			}
			if domainIdentityFailed {
				return nil, ErrServerIdentityDomain
			}
			if errors.Is(err, ErrServerIdentity) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %w", ErrServerIdentity, err)
		}
		identityOnDomain = false
		// Out of budget: a fallback attempt would only fail on the expired
		// context and clobber the error that names the real address.
		if ctx.Err() != nil {
			break
		}
	}
	if last == nil {
		return nil, errors.New("enrollment file has no dial address")
	}
	if identityOnDomain {
		return nil, ErrServerIdentityDomain
	}
	if errors.Is(last, context.DeadlineExceeded) || errors.Is(last, os.ErrDeadlineExceeded) {
		return nil, fmt.Errorf("cannot reach server at %s:%d — check the address and that vpsctld is running (timed out after %s)",
			lastAddr, dialPort(eph, lastAddr), enrollTimeout)
	}
	return nil, last
}

// wrapDialIdentity wraps a TLS identity failure from a single-address dial
// (ws/grpc — both dial DialHost only): at the enrolled DOMAIN the failover
// walk continues to the remaining transports, including cleartext wsn (wsn
// design §3); at the IP it stays terminal.
func wrapDialIdentity(p vault.Profile, err error) error {
	if h := p.DialHost(); isDomainDial(p, h) {
		return fmt.Errorf("%w: %w", ErrServerIdentityDomain, err)
	}
	return fmt.Errorf("%w: %w", ErrServerIdentity, err)
}

// dialTLS connects to address (the dialed host) while verifying the cert
// against serverName (the identity host — the domain when present). Splitting
// the two is what lets a client reach the server by IP while the cert keeps
// its domain SAN (design review 2026-10-11). Hostnames dial IPv4 first
// (v4Addr). trustSystem widens the pool to system roots + pin and is set
// ONLY by Noise-carried dials (wsn) on a reverse-proxied domain leg;
// every TLS-carried dial passes false (pinned CA only).
type tlsDialOptions struct {
	address     string
	serverName  string
	port        int
	verifyCA    []byte
	cert        *tls.Certificate
	trustSystem bool
}

func dialTLS(ctx context.Context, o tlsDialOptions) (io.ReadWriteCloser, error) {
	cfg, err := clientTLSConfig(o.serverName, o.verifyCA, o.cert, o.trustSystem)
	if err != nil {
		return nil, err
	}
	d := &tls.Dialer{Config: cfg}
	// One dial (connect + handshake) is bounded so a blackholed path fails
	// over instead of hanging the walk; the connection outlives this ctx.
	dctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	c, err := d.DialContext(dctx, "tcp", net.JoinHostPort(v4Addr(o.address), strconv.Itoa(o.port)))
	if err != nil {
		if isIdentityError(err) {
			return nil, fmt.Errorf("%w: %w", ErrServerIdentity, err)
		}
		return nil, err
	}
	// The very first bytes after the handshake classify our branch.
	if _, err := c.(*tls.Conn).Write(branchMagic); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func clientTLSConfig(serverName string, verifyCA []byte, cert *tls.Certificate, trustSystem bool) (*tls.Config, error) {
	var pool *x509.CertPool
	if trustSystem {
		// Noise-carried dials only (wsn on a reverse-proxied domain leg):
		// the front may be a TLS-terminating proxy (Cloudflare) whose
		// publicly-trusted cert must pass, while the pinned CA keeps
		// accepting a directly-served server cert. End-to-end Noise IK
		// authentication is independent of this pool, so widening here
		// grants the front no identity power. TLS-carried transports
		// never reach this branch.
		pool, _ = x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
	} else {
		pool = x509.NewCertPool()
	}
	if len(verifyCA) > 0 && !pool.AppendCertsFromPEM(verifyCA) {
		return nil, errors.New("invalid server verify CA")
	}
	cfg := &tls.Config{
		RootCAs: pool,
		// The domain is the cert identity even when we dial the server by IP:
		// the cert's SAN carries both, and ServerName pins the name we verify
		// against (design review 2026-10-11).
		ServerName: serverName,
		MinVersion: tls.VersionTLS13,
	}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return cfg, nil
}

// isIdentityError reports whether the TLS failure is an identity mismatch
// (wrong host / foreign CA) rather than a transport problem — the two are
// never interchangeable (spec §7).
func isIdentityError(err error) bool {
	var (
		ua x509.UnknownAuthorityError
		he x509.HostnameError
		ce x509.CertificateInvalidError
	)
	return errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ce)
}

// dialFor opens a stream connection with the pair failover walk (no http —
// one-shot). Put/Get/RunOnce use it; DialProto pins a single transport.
func dialFor(ctx context.Context, p vault.Profile) (io.ReadWriteCloser, error) {
	var conn io.ReadWriteCloser
	_, err := withFailover(ctx, p, dialPairs(p, p.DialProto, "", notHTTP), nil,
		func(ctx context.Context, p vault.Profile, proto string) error {
			dial, ok := protoDials[proto]
			if !ok {
				return errUnsupported(proto)
			}
			c, err := dial(ctx, p)
			if err != nil {
				return err
			}
			conn = c
			return nil
		})
	if err != nil {
		return nil, err
	}
	return conn, nil
}
