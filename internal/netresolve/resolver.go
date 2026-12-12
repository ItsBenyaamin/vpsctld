// Package netresolve resolves DNS names for the client without depending on
// an external DoH client or proxy. It performs DNS-over-HTTPS itself, keeps a
// small TTL cache, and can fall back to the operating system's resolver.
//
// The zero configuration uses the system resolver, so library users (and
// tests) never reach the network by surprise. The CLI and TUI install an
// explicit configuration from the vault's DNS settings before dialing.
package netresolve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// ECHMode selects whether Encrypted Client Hello is fetched and required.
type ECHMode int

const (
	// ECHAuto uses ECH when the HTTPS RR provides it and falls back
	// silently when it does not.
	ECHAuto ECHMode = iota
	// ECHOn requires ECH to be fetched and accepted.
	ECHOn
	// ECHOff never looks up or offers ECH.
	ECHOff
)

// Mode selects where answers come from.
type Mode string

const (
	// ModeAuto tries DoH first and falls back to the system resolver when
	// the DoH transport itself fails.
	ModeAuto Mode = "auto"
	// ModeDoH uses DoH only; a transport failure is an error.
	ModeDoH Mode = "doh"
	// ModeSystem uses the operating system resolver only (no DoH, so no
	// HTTPS RR/ECH lookup).
	ModeSystem Mode = "system"
)

// Proven defaults on a network that blocks named DoH endpoints but allows
// 8.8.8.8 by IP: the URL host is the IP (also the TLS server name) and the
// HTTP Host header is Google's DoH name.
const (
	DefaultURL        = "https://8.8.8.8/dns-query"
	DefaultServerName = "8.8.8.8"
	DefaultHost       = "dns.google"
	DefaultBootstrap  = "8.8.8.8:443"
	DefaultTimeout    = 5 * time.Second

	minTTL = 60 * time.Second
	maxTTL = time.Hour
	negTTL = 60 * time.Second
)

// Config is one resolver configuration. Empty fields are filled from the
// defaults; ServerName, Host, and Bootstrap fall back to the URL when a
// custom endpoint is given.
type Config struct {
	Mode       Mode
	URL        string
	ServerName string // TLS SNI / certificate identity
	Host       string // HTTP Host header
	Bootstrap  string // address to dial (host[:port]); empty = URL host
	Timeout    time.Duration
}

// ConfigFrom builds a Config from stored/flag strings. An empty mode is
// auto; an empty URL selects the proven IP default. Explicit non-empty
// values win over both the defaults and the URL-derived values.
func ConfigFrom(mode, rawURL, serverName, host, bootstrap string) Config {
	c := Config{Mode: ModeAuto, Timeout: DefaultTimeout}
	if rawURL == "" {
		c.URL = DefaultURL
		c.ServerName = DefaultServerName
		c.Host = DefaultHost
		c.Bootstrap = DefaultBootstrap
	} else {
		c.URL = rawURL
		c.ServerName = serverName
		c.Host = host
		c.Bootstrap = bootstrap
	}
	if mode != "" {
		c.Mode = Mode(strings.ToLower(strings.TrimSpace(mode)))
	}
	if serverName != "" {
		c.ServerName = strings.TrimSpace(serverName)
	}
	if host != "" {
		c.Host = strings.TrimSpace(host)
	}
	if bootstrap != "" {
		c.Bootstrap = strings.TrimSpace(bootstrap)
	}
	return c.normalize()
}

func (c Config) normalize() Config {
	if c.Mode == "" {
		c.Mode = ModeAuto
	}
	if c.URL == "" {
		c.URL = DefaultURL
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	u, err := url.Parse(c.URL)
	if err == nil && u.Host != "" {
		host := u.Hostname()
		if c.ServerName == "" {
			c.ServerName = host
		}
		if c.Host == "" {
			c.Host = host
		}
		if c.Bootstrap == "" && net.ParseIP(host) != nil {
			c.Bootstrap = net.JoinHostPort(host, portFor(u.Scheme))
		}
	}
	if c.Bootstrap != "" {
		c.Bootstrap = normalizeHostPort(c.Bootstrap, "443")
	}
	return c
}

// Validate checks a normalized configuration for the values the UI and CLI
// accept. It deliberately requires https: a plaintext DoH endpoint would
// leak every queried name.
func Validate(c Config) error {
	c = c.normalize()
	switch c.Mode {
	case ModeAuto, ModeDoH, ModeSystem:
	default:
		return fmt.Errorf("DNS mode must be auto, doh or system (got %q)", c.Mode)
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return fmt.Errorf("DoH URL %q: %w", c.URL, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("DoH URL %q must use https", c.URL)
	}
	if u.Host == "" {
		return fmt.Errorf("DoH URL %q is missing a host", c.URL)
	}
	if strings.ContainsAny(c.ServerName, " /?#") {
		return fmt.Errorf("DoH TLS server name %q is not a host name", c.ServerName)
	}
	if strings.ContainsAny(c.Host, " /?#") {
		return fmt.Errorf("DoH Host header %q is not a host name", c.Host)
	}
	if c.Bootstrap != "" {
		host, _, err := net.SplitHostPort(c.Bootstrap)
		if err != nil || host == "" {
			return fmt.Errorf("DoH bootstrap %q must be host[:port]", c.Bootstrap)
		}
	}
	if c.Timeout <= 0 || c.Timeout > time.Minute {
		return fmt.Errorf("DoH timeout must be between 1s and 1m")
	}
	return nil
}

// Record is the cached answer for one name. IPv4 puts the HTTPS RR's
// preferred hints first, then the A records, so a poisoned A answer cannot
// override the hints the domain owner published.
type Record struct {
	IPv4   []net.IP
	ECH    []byte
	TTL    time.Duration
	Source string // doh | system | system (doh failed: …)
}

type resolver struct {
	cfg  Config
	http httpDoer
}

// httpDoer lets tests inject httptest's client without duplicating the
// transport. Production always installs *http.Client.
type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type cacheEntry struct {
	rec     Record
	err     error
	expires time.Time
}

var (
	mu     sync.RWMutex
	active *resolver

	cacheMu sync.Mutex
	cache   = make(map[string]cacheEntry)

	// Injected by tests.
	now          = time.Now
	systemLookup = net.DefaultResolver.LookupIP
)

// Configure installs c for this process and clears the cache, because an
// answer from the previous endpoint is not valid for the new one.
func Configure(c Config) error {
	c = c.normalize()
	if err := Validate(c); err != nil {
		return err
	}
	r := &resolver{cfg: c, http: c.newHTTPClient()}
	mu.Lock()
	active = r
	mu.Unlock()
	cacheMu.Lock()
	cache = make(map[string]cacheEntry)
	cacheMu.Unlock()
	return nil
}

// Lookup returns the addresses, ECH config, and TTL for name. When no
// configuration was installed it uses the system resolver.
func Lookup(ctx context.Context, name string) (Record, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return Record{}, errors.New("empty DNS name")
	}
	mu.RLock()
	r := active
	mu.RUnlock()
	if r == nil || r.cfg.Mode == ModeSystem {
		return cached(name, func() (Record, error) { return systemRecord(ctx, name) })
	}
	return r.lookup(ctx, name)
}

// LookupIPv4 returns the addresses to dial, hints first. An empty slice
// with a nil error means the name exists but publishes no IPv4 address.
func LookupIPv4(ctx context.Context, name string) ([]net.IP, error) {
	rec, err := Lookup(ctx, name)
	return rec.IPv4, err
}

// FirstIPv4 returns the first IPv4 address for host, or host unchanged
// when host is already an IP literal, resolution fails, or no A record
// exists — so the caller's dialer still gets a chance via the system
// resolver. The caller bounds the lookup through ctx.
func FirstIPv4(ctx context.Context, host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	ips, err := LookupIPv4(ctx, host)
	if err != nil || len(ips) == 0 {
		return host
	}
	return ips[0].String()
}

// ECH returns the ECHConfigList and TTL for name. A successful answer
// without ECH is (nil, 0, nil) — a fact, not a failure.
func ECH(ctx context.Context, name string) ([]byte, time.Duration, error) {
	rec, err := Lookup(ctx, name)
	if err != nil {
		return nil, 0, err
	}
	return rec.ECH, rec.TTL, nil
}

func (r *resolver) lookup(ctx context.Context, name string) (Record, error) {
	if rec, err, ok := cacheGet(name); ok {
		return rec, err
	}
	rec, err := r.dohLookup(ctx, name)
	if err != nil {
		Debugf("dns: doh lookup for %s failed: %v", name, err)
	}
	if err != nil && r.cfg.Mode == ModeAuto && ctx.Err() == nil {
		sys, serr := systemRecord(ctx, name)
		if serr == nil {
			sys.Source = "system (doh failed: " + truncate(err.Error(), 120) + ")"
			rec, err = sys, nil
			Debugf("dns: system fallback for %s: %v", name, sys.IPv4)
		} else {
			err = fmt.Errorf("doh: %v; system: %w", err, serr)
			Debugf("dns: system fallback for %s failed: %v", name, serr)
		}
	}
	if err == nil {
		Debugf("dns: resolved %s -> %v ech=%dB (%s)", name, rec.IPv4, len(rec.ECH), rec.Source)
	}
	if ctx.Err() == nil {
		cachePut(name, rec, err)
	}
	return rec, err
}

func systemRecord(ctx context.Context, name string) (Record, error) {
	ips, err := systemLookup(ctx, "ip4", name)
	if err != nil {
		return Record{}, err
	}
	return Record{IPv4: dedupIPs(ips), TTL: negTTL, Source: "system"}, nil
}

func cached(name string, fn func() (Record, error)) (Record, error) {
	if rec, err, ok := cacheGet(name); ok {
		return rec, err
	}
	rec, err := fn()
	cachePut(name, rec, err)
	return rec, err
}

func cacheGet(name string) (Record, error, bool) {
	cacheMu.Lock()
	entry, ok := cache[name]
	cacheMu.Unlock()
	if !ok {
		return Record{}, nil, false
	}
	if !now().Before(entry.expires) {
		cacheMu.Lock()
		delete(cache, name)
		cacheMu.Unlock()
		return Record{}, nil, false
	}
	return cloneRecord(entry.rec), entry.err, true
}

func cachePut(name string, rec Record, err error) {
	ttl := rec.TTL
	if err != nil {
		ttl = negTTL
	}
	if ttl < minTTL {
		ttl = minTTL
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}
	cacheMu.Lock()
	cache[name] = cacheEntry{rec: cloneRecord(rec), err: err, expires: now().Add(ttl)}
	cacheMu.Unlock()
}

func cloneRecord(rec Record) Record {
	out := rec
	out.IPv4 = append([]net.IP(nil), rec.IPv4...)
	out.ECH = append([]byte(nil), rec.ECH...)
	return out
}

func dedupIPs(ips []net.IP) []net.IP {
	seen := make(map[string]bool, len(ips))
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		key := v4.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v4)
	}
	return out
}

func normalizeHostPort(addr, defPort string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), defPort)
}

func portFor(scheme string) string {
	if scheme == "http" {
		return "80"
	}
	return "443"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Debugf reports diagnostics on stderr when VPSCTL_DEBUG is set. This is
// the single gated-debug helper for the client packages.
func Debugf(format string, args ...any) {
	if os.Getenv("VPSCTL_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "[vpsctl] "+format+"\n", args...)
	}
}
