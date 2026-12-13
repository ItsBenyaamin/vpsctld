package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"vpscontroller/internal/netresolve"
	"vpscontroller/internal/vault"
)

// The dial plan: everything the client needs to
// reach the server — which addresses, in which order, on which port, with
// which cert identity and TLS trust pool, and which transport ladder per
// address — resolved in exactly one place. The dialers (TLS, ws, grpc, wsn,
// http) and the failover walk all ask the plan instead of re-deriving the
// "is this the proxied-domain leg?" policy from the profile themselves.

// leg is one dialable address with its transport facts resolved once.
type leg struct {
	Addr string
	// Port is the TCP port for this address: the reverse-proxied domain
	// dials 443 — the proxy's standard port — every other address dials
	// the app port.
	Port int
	// ServerName is the name the server cert is verified against. The IP
	// leg verifies the IP SAN and omits SNI; the domain leg verifies the
	// domain.
	ServerName string
	// TrustSystem records that this leg is the enrolled domain behind a
	// reverse proxy (ReverseProxy profile, no dial pin) — the ONLY legs
	// where a TLS-terminating front may present a publicly-trusted cert.
	// It may be consumed ONLY by Noise-carried transports (wsn/wss):
	// their server identity is the pinned Noise static end-to-end, so
	// the front is a dumb pipe and TLS trust proves nothing. The
	// TLS-carried transports (tcp/ws/grpc enroll+session) must NOT read
	// it: for them the pinned ServerVerifyCA is the server identity, and
	// widening to system roots would let anyone holding a public cert
	// for the domain impersonate the server and read the session.
	TrustSystem bool
	// Proxied reports whether this leg is the enrolled DOMAIN behind a
	// TLS-terminating front (nginx, Cloudflare) rather than the bare IP.
	Proxied bool
}

// legFor resolves the transport facts for one dial address. Every caller —
// TLS dial, ws, grpc, wsn, http, the ladder — reads the leg instead of
// re-deriving these from the profile, so a policy change lands here once.
func legFor(p vault.Profile, addr string) leg {
	return leg{
		Addr:        addr,
		Port:        dialPort(p, addr),
		ServerName:  dialServerName(p, addr),
		TrustSystem: trustSystemFor(p, addr),
		Proxied:     isDomainDial(p, addr) || pinOnProxyPort(p),
	}
}

// pinOnProxyPort reports whether the dial pin targets 443 — the standard
// HTTPS door a proxy or origin front listens on. Such a leg behaves like a
// proxied domain for ordering: raw tcp cannot traverse an HTTP front, and
// wsn's Noise frames do, so wsn goes first.
func pinOnProxyPort(p vault.Profile) bool {
	pin := p.DialPin()
	if pin == "" {
		return false
	}
	port, err := pinPort(pin)
	return err == nil && port == 443
}

// dialHostLeg is legFor on the address the profile actually connects to
// (DialHost) — the single-address dialers (ws, grpc) and reconnect's error
// messages all use it.
func dialHostLeg(p vault.Profile) leg {
	if pin := p.DialPin(); pin != "" {
		if host, err := pinHost(pin); err == nil {
			return legFor(p, host)
		}
	}
	return legFor(p, p.DialHost())
}

// dialTargets returns the addresses to try for a profile, in order.
// Three pin styles, different precedence:
//   - --dial-host (ConnectDialHost): hard single address — no failover within
//     the pair walk (used for DNS-spoof / bad-egress cases).
//   - connect PARAM non-empty ("domain"/"ip"): reorder preference, BOTH
//     addresses kept — enroll/setup show and try a fallback.
//   - p.Connect FIELD set (pair-walk attempt pin): exactly that address —
//     the other address is the NEXT GROUP in the failover walk, not an
//     in-dial fallback.
//
// No pin (auto) prefers the domain when the server is reverse-proxied and
// the IP otherwise.
func dialTargets(p vault.Profile, connect string) []string {
	p = p.ApplyConnect(connect)
	if pin := p.DialPin(); pin != "" {
		host, err := pinHost(pin)
		if err != nil {
			// A malformed pin must never become a dial to a made-up
			// host. Every dial entry point validates first
			// (ValidateProfileDial), so this only fires if one was
			// missed: return no target and let the walk fail loudly
			// instead of inventing an address.
			return nil
		}
		return []string{host}
	}
	var domain, ip string
	if p.Host != "" && p.Host != p.IP {
		domain = p.Host
	}
	if p.IP != "" && p.IP != p.Host {
		ip = p.IP
	}
	if connect == "" {
		// Field pin: hard single address for this pair attempt.
		switch p.Connect {
		case "domain":
			if domain != "" {
				return []string{domain}
			}
		case "ip":
			if ip != "" {
				return []string{ip}
			}
		}
	}
	// Auto or param pin: reverse proxy means the domain is reachable
	// through nginx; otherwise prefer the direct IP. A param pin inverts
	// the preference but keeps the other address as fallback.
	preferDomain := p.ReverseProxy
	switch connect {
	case "domain":
		preferDomain = true
	case "ip":
		preferDomain = false
	}
	var order []string
	if preferDomain {
		if domain != "" {
			order = append(order, domain)
		}
		if ip != "" {
			order = append(order, ip)
		}
	} else {
		if ip != "" {
			order = append(order, ip)
		}
		if domain != "" {
			order = append(order, domain)
		}
	}
	// Neither distinct address resolved (host == ip, or only one known):
	// fall back to the identity host so we always have somewhere to dial.
	if len(order) == 0 {
		if h := p.IdentityHost(); h != "" {
			order = append(order, h)
		}
	}
	return order
}

// pinHost and pinPort split a dial pin into its address and TCP port. They
// return an error instead of guessing: the old SplitHostPort fallback turned
// a stored "https://example.net" into host "https" and port 443, so the client
// dialed a host that never existed. Bare addresses use 443 — the
// HTTPS/proxy door the pin exists to reach — and an explicit host:port keeps
// that port, so a daemon on a custom port stays reachable without a proxy.
func pinHost(pin string) (string, error) {
	host, _, err := splitDialHost(pin)
	if err != nil {
		return "", fmt.Errorf("dial host %q %v", pin, err)
	}
	return host, nil
}

func pinPort(pin string) (int, error) {
	_, port, err := splitDialHost(pin)
	if err != nil {
		return 0, fmt.Errorf("dial host %q %v", pin, err)
	}
	return port, nil
}

// splitDialHost is the single parser behind validation and the dial plan:
// host[:port], a bare IPv4 or hostname (port 443), or an IPv6 literal with
// or without brackets. The error never includes the value (callers add it)
// and never accepts a URL.
func splitDialHost(d string) (host string, port int, err error) {
	if strings.Contains(d, "://") {
		return "", 0, errors.New("is a URL, not an address")
	}
	if h, ps, splitErr := net.SplitHostPort(d); splitErr == nil {
		n, perr := strconv.Atoi(ps)
		if perr != nil || n < 1 || n > 65535 {
			return "", 0, errors.New("has an invalid port")
		}
		if h == "" {
			return "", 0, errors.New("is missing a host")
		}
		return h, n, nil
	} else if strings.Count(d, ":") > 1 {
		// More than one colon without brackets is an unbracketed IPv6
		// literal; accept it as a bare address (strip optional brackets
		// that outlived a missing port, e.g. "[::1]").
		return StripBrackets(d), 443, nil
	}
	return d, 443, nil
}

// NormalizeDialHost turns operator input into a bare dial address: a pasted
// URL keeps only its host and optional port (scheme, credentials, path,
// query and fragment are dropped). An input that is non-empty but yields no
// address (e.g. just "https://") is an error, never a silent clear.
//
// This is for INPUT only. A value already stored in the vault is never
// reinterpreted: ValidateProfileDial rejects it, because guessing what a
// bad pin was meant to say could silently redirect a connection.
func NormalizeDialHost(raw string) (string, error) {
	d := strings.TrimSpace(raw)
	if d == "" {
		return "", nil
	}
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	// Credentials and path/query/fragment all start at one of these.
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if i := strings.LastIndex(d, "@"); i >= 0 {
		d = d[i+1:]
	}
	if d == "" || d == ":" {
		return "", fmt.Errorf("dial host %q has no address", strings.TrimSpace(raw))
	}
	return d, nil
}

// ValidateDialHost checks the syntax of a --dial-host value without touching
// the network: empty (unset), an IP literal, a bare hostname, or host:port.
// It is safe to call from a UI goroutine; whether the address is reachable
// and whether its certificate matches the pinned CA are settled by the dial.
// A URL is rejected explicitly (with the host it would have dialed) rather
// than surfacing as a confusing port error.
func ValidateDialHost(d string) error {
	if d == "" {
		return nil
	}
	if strings.Contains(d, "://") {
		if norm, err := NormalizeDialHost(d); err == nil {
			return fmt.Errorf("dial host %q is a URL, not an address — use %q", d, norm)
		}
		return fmt.Errorf("dial host %q is a URL, not an address", d)
	}
	host, _, err := splitDialHost(d)
	if err != nil {
		return fmt.Errorf("dial host %q %v", d, err)
	}
	if host == "" {
		return fmt.Errorf("dial host %q is missing a host", d)
	}
	if strings.ContainsAny(host, " /?#@") {
		return fmt.Errorf("dial host %q is not an address", d)
	}
	return nil
}

// ValidateProfileDial rejects a stored dial pin that is not an address — a
// URL pasted into the field, for example. It runs before any target list is
// built, so the failure is one actionable message instead of a failover walk
// that dials "https" or a bracketed URL. It never rewrites the value: an
// operator's stored choice is either used as-is or refused.
func ValidateProfileDial(p vault.Profile) error {
	pin := p.DialPin()
	if pin == "" {
		return nil
	}
	if err := ValidateDialHost(pin); err != nil {
		name := p.Name
		if name == "" {
			name = p.ID
		}
		if name == "" {
			name = "<profile>"
		}
		return fmt.Errorf("%v — fix it with `vpsctl set --profile %q --dial-host <host[:port]>`, or remove it with `vpsctl set --profile %q --clear-dial-host`",
			err, name, name)
	}
	return nil
}

// dialPort is the TCP port to dial for addr (the one-number port model):
// the reverse-proxied DOMAIN dials 443 — the proxy's standard port — and
// every other address dials the app port. A profile whose host is its own IP
// (or has no distinct domain) never gets the 443 shortcut: there is no proxy
// in front of a bare address. A dial pin (--dial-host or the stored override)
// bypasses the profile's address:port entirely, so it dials its own port.
func dialPort(p vault.Profile, addr string) int {
	if pin := p.DialPin(); pin != "" {
		if port, err := pinPort(pin); err == nil {
			return port
		}
		return p.Port
	}
	if p.ReverseProxy && addr == p.Host && p.Host != p.IP {
		return 443
	}
	return p.Port
}

// isDomainDial reports whether we are dialing the enrolled DOMAIN rather
// than the bare IP.
func isDomainDial(p vault.Profile, addr string) bool {
	return p.Host != "" && p.Host != p.IP && addr == p.Host
}

// trustSystemFor reports whether a Noise-carried (wsn) dial on this leg
// may additionally accept public roots — only when the profile actually
// says a reverse proxy fronts the domain (the enrollment-time opt-in;
// there is no separate field and ReverseProxy is it). Direct-domain
// profiles stay pinned to ServerVerifyCA even though they dial a DNS
// name. TLS-carried transports ignore this entirely and always pin (see
// leg.TrustSystem).
func trustSystemFor(p vault.Profile, addr string) bool {
	if p.DialPin() != "" {
		// We are explicitly dialing an arbitrary address; never widen to
		// system roots — the pinned CA is the whole point.
		return false
	}
	return p.ReverseProxy && isDomainDial(p, addr)
}

// dialServerName is the name the server cert is verified against for addr.
// Every leg sends the profile's identity (the enrolled domain) as SNI, even
// when the TCP target is the bare IP. The cert carries both SANs under the
// same pinned CA, so verification does not loosen — only which SAN we match.
// A ClientHello with no SNI (or an IP-literal SNI, which Go never sends) is
// reset by DPI on this network's non-standard door; the domain SNI passes.
// A bootstrapped dial to an arbitrary address keeps the same identity.
func dialServerName(p vault.Profile, addr string) string {
	return p.IdentityHost()
}

// dialPair is one (address, protocol) attempt in the failover walk: the
// chosen address is tried with every protocol first, then the other
// address with every protocol.
type dialPair struct {
	Addr  string
	Proto string
	// onlyAfterProxyDenied marks the wsn carriage appended after a pinned
	// ws/grpc domain attempt: it runs only when that attempt was refused
	// with a proxy 403 (Cloudflare's edge), never otherwise.
	onlyAfterProxyDenied bool
}

// dialPairs builds the ordered attempt list: every protocol on the
// preferred address, then every protocol on the fallback address.
// connect reorders the address groups (chosen first) but keeps both —
// the other address is the next GROUP, not an in-dial fallback.
// filter (nil = none) drops protocols from both groups (shell: no http).
// A reverse-proxy front terminates HTTP(S) only (wss→ws, grpc, wsn on
// 80/443): raw tcp on the public name cannot traverse it, so the domain
// group skips tcp whenever the IP group exists to carry it — paying a
// full CF timeout on every command for a leg that can never win.
// ponytail: a front that DOES proxy raw tcp (nginx stream on 443) loses
// the domain-tcp leg here; add a per-profile knob if that ever appears.
// Audit M-1: on a reverse-proxy profile the proxied-domain leg tries wsn
// FIRST (unpinned walks) — whatever terminates TLS there (a deliberate
// nginx front, or an attacker with a publicly-trusted cert for the
// domain) can read the ws/grpc TLS-carried sessions, but the Noise IK
// handshake in wsn authenticates the server static end-to-end, so its
// frames are opaque to the front. The TLS transports stay behind it as
// fallbacks; the IP leg is unchanged (pinned-CA TLS, no front).
func dialPairs(p vault.Profile, pinnedProto, connect string, filter func(proto string) bool) []dialPair {
	p = p.ApplyConnect(connect)
	// Effective pin: an explicit per-invocation pin (CLI --protocol or the
	// TUI dialog, passed as pinnedProto) wins; otherwise the profile's own
	// pin applies — DialProto (session CLI override) first, then the
	// enroll-mandated Protocol. pinnedProto arriving equal to Protocol
	// with no DialProto is the enroll pin carried by PinnedProto()
	// callers (dialFor/transfers), not an explicit override.
	effective := pinnedProto
	if effective == "" {
		effective = p.PinnedProto()
	}
	cliSourced := p.DialProto != "" || (pinnedProto != "" && pinnedProto != p.Protocol)
	protos := failoverOrder(effective)
	if filter != nil {
		kept := protos[:0:0]
		for _, proto := range protos {
			if filter(proto) {
				kept = append(kept, proto)
			}
		}
		protos = kept
	}
	addrs := dialTargets(p, connect)
	pairs := make([]dialPair, 0, len(addrs)*len(protos))
	for _, addr := range addrs {
		lg := legFor(p, addr)
		hasIP := p.IP != "" && p.IP != p.Host
		proxied := p.ReverseProxy || pinOnProxyPort(p)
		skipTCP := proxied && effective != "tcp" && lg.Proxied && hasIP
		legProtos := protos
		if proxied && effective == "" && lg.Proxied {
			legProtos = wsnFirst(protos)
		}
		for _, proto := range legProtos {
			if skipTCP && proto == "tcp" {
				continue
			}
			pairs = append(pairs, dialPair{Addr: addr, Proto: proto})
			// Pinned ws/grpc on a proxied domain: a CF edge 403 means the
			// upgrade never reaches the server. Retry the same address as
			// wsn (Noise rides inside the frames, so the edge is just a
			// pipe) — the "pinned" promise is the stream, not one carriage.
			// STRICT for enroll pins: this appendix applies ONLY to
			// CLI-sourced pins (DialProto set, or an explicit pinnedProto
			// argument naming a different transport than Protocol). An
			// enroll-mandated ws/grpc pin walks ONLY that transport.
			if cliSourced && (effective == "ws" || effective == "grpc") && lg.Proxied {
				pairs = append(pairs, dialPair{Addr: addr, Proto: "wsn", onlyAfterProxyDenied: true})
			}
		}
	}
	return pairs
}

// wsnFirst moves wsn to the front of an unpinned protocol list (audit
// M-1 — proxied-domain leg). No-op when wsn is absent.
func wsnFirst(protos []string) []string {
	for i, proto := range protos {
		if proto == "wsn" {
			out := make([]string, 0, len(protos))
			out = append(out, protos[i])
			out = append(out, protos[:i]...)
			out = append(out, protos[i+1:]...)
			return out
		}
	}
	return protos
}

// StripBrackets removes one surrounding pair of square brackets, if any.
func StripBrackets(d string) string {
	return strings.TrimSuffix(strings.TrimPrefix(d, "["), "]")
}

// v4Addr rewrites a hostname to its first A record so a broken v6 route
// (e.g. a local tunnel hijacking ::/0 and RST-ing) cannot blackhole the
// dial; IP literals and names without an A record pass through. The process
// resolver is used here (DoH in production), so a dead system resolver does
// not poison every dial. TLS identity is unaffected: ServerName already
// carries the cert identity.
func v4Addr(host string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return netresolve.FirstIPv4(ctx, host)
}
