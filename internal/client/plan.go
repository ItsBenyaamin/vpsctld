package client

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"vpscontroller/internal/vault"
)

// The dial plan (README §5, wsn design §3): everything the client needs to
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
	// TrustSystem widens the TLS pool to public roots only on the
	// proxied-domain leg, where a TLS-terminating front presents a
	// publicly-trusted cert.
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
	return pin != "" && pinPort(pin) == 443
}

// dialHostLeg is legFor on the address the profile actually connects to
// (DialHost) — the single-address dialers (ws, grpc) and reconnect's error
// messages all use it.
func dialHostLeg(p vault.Profile) leg {
	return legFor(p, p.DialHost())
}

// dialTargets returns the addresses to try for a profile, in order.
// Three pin styles, different precedence:
//   - --dial-host (ConnectDialHost): hard single address — no failover within
//     the pair walk (used for DNS-spoof / bad-egress cases).
//   - connect PARAM non-empty ("domain"/"ip"): reorder preference, BOTH
//     addresses kept — enroll/setup show and try a fallback (wsn design §3).
//   - p.Connect FIELD set (pair-walk attempt pin): exactly that address —
//     the other address is the NEXT GROUP in the failover walk, not an
//     in-dial fallback.
//
// No pin (auto) prefers the domain when the server is reverse-proxied and
// the IP otherwise.
func dialTargets(p vault.Profile, connect string) []string {
	p = p.ApplyConnect(connect)
	if pin := p.DialPin(); pin != "" {
		return []string{pinHost(pin)}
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

// pinHost and pinPort split a dial pin into its address and TCP port. Bare
// addresses use 443 — the HTTPS/proxy door the pin exists to reach — and an
// explicit host:port keeps that port, so a daemon on a custom port stays
// reachable without a proxy.
func pinHost(pin string) string {
	if h, _, err := net.SplitHostPort(pin); err == nil && h != "" {
		return h
	}
	return pin
}

func pinPort(pin string) int {
	if _, ps, err := net.SplitHostPort(pin); err == nil {
		if n, err := strconv.Atoi(ps); err == nil && n > 0 && n < 65536 {
			return n
		}
	}
	return 443
}

// ValidateDialHost checks the syntax of a --dial-host value without touching
// the network: empty (unset), an IP literal, a bare hostname, or host:port.
// It is safe to call from a UI goroutine; whether the address is reachable
// and whether its certificate matches the pinned CA are settled by the dial.
func ValidateDialHost(d string) error {
	if d == "" {
		return nil
	}
	host := d
	if h, ps, err := net.SplitHostPort(d); err == nil {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("dial host %q has an invalid port", d)
		}
		host = h
	} else if strings.Count(d, ":") > 1 {
		// More than one colon without brackets is an unbracketed IPv6
		// literal; accept it as a bare address.
		host = d
	}
	if host == "" {
		return fmt.Errorf("dial host %q is missing a host", d)
	}
	if strings.ContainsAny(host, " /") {
		return fmt.Errorf("dial host %q is not an address", d)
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
		return pinPort(pin)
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

// trustSystemFor widens the TLS pool to public roots only when the profile
// actually says a reverse proxy fronts the domain. Direct-domain profiles
// stay pinned to ServerVerifyCA even though they dial a DNS name.
func trustSystemFor(p vault.Profile, addr string) bool {
	if p.DialPin() != "" {
		// We are explicitly dialing an arbitrary address; never widen to
		// system roots — the pinned CA is the whole point.
		return false
	}
	return p.ReverseProxy && isDomainDial(p, addr)
}

// dialServerName is the name the server cert is verified against for addr.
// The IP leg verifies the IP SAN and omits SNI: some paths (and one user's
// new provider) drop a domain SNI sent to a non-standard port. The cert
// carries both SANs under the same pinned CA, so this does not loosen
// identity — only which SAN we match. A dial pin dials an address the
// profile did not resolve; it carries the cert identity as SNI so TLS
// verifies Host even though we connect to an arbitrary host/IP.
func dialServerName(p vault.Profile, addr string) string {
	if p.DialPin() != "" {
		return p.IdentityHost()
	}
	if addr == p.IP && p.IP != "" && p.IP != p.Host {
		return p.IP
	}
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
	protos := failoverOrder(pinnedProto)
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
		skipTCP := proxied && pinnedProto != "tcp" && lg.Proxied && hasIP
		legProtos := protos
		if proxied && pinnedProto == "" && lg.Proxied {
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
			if (pinnedProto == "ws" || pinnedProto == "grpc") && lg.Proxied {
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

// v4Addr rewrites a hostname to its first A record so a broken v6 route
// (e.g. a local tunnel hijacking ::/0 and RST-ing) cannot blackhole the
// dial; IP literals and names without an A record pass through. TLS
// identity is unaffected: ServerName already carries the cert identity.
func v4Addr(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", host)
	if err != nil || len(ips) == 0 {
		return host
	}
	return ips[0].String()
}
