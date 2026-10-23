package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vpscontroller/internal/vault"
)

// Terminal error classes (spec §6.3): identical on every transport, so
// failing over would only multiply throttling.
var (
	// ErrAuthRejected is the stable passphrase-rejection message (spec §7).
	ErrAuthRejected = errors.New("authentication rejected by server")
	// ErrNotAuthorized is the stable revoked/unknown-device message (spec §7).
	ErrNotAuthorized = errors.New("device not authorized — re-enroll with vpsctl setup")
	// ErrEnrollmentClosed is the stable closed-window message (spec §7).
	ErrEnrollmentClosed = errors.New("enrollment closed")
	// ErrShellHTTP: the one-shot http transport has no PTY (spec §5.7).
	ErrShellHTTP = errors.New("shell not allowed")
	// ErrUnsupportedProtocol pins or preference names a transport we have.
	ErrUnsupportedProtocol = errors.New("unsupported protocol")
	// ErrUnreachable wraps the last transport cause when the whole failover
	// order failed (spec §6.3) — CLI exit 2.
	ErrUnreachable = errors.New("all protocols unreachable")
	// ErrFileTooLarge is the stable transfer-size refusal (spec §7) — CLI
	// exit 4.
	ErrFileTooLarge = errors.New("file too large")
)

// canonicalProtos is the failover ladder (spec §6.3): tcp → ws → grpc →
// wsn → http.
var canonicalProtos = []string{"tcp", "ws", "grpc", "wsn", "http"}

// failoverOrder returns the protocols to attempt: pinned → [X] only
// (disables failover, spec §6.3); else the canonical ladder.
func failoverOrder(pinned string) []string {
	if pinned != "" {
		return []string{pinned}
	}
	return append([]string(nil), canonicalProtos...)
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
		proxiedDomain := isDomainDial(p, addr)
		hasIP := p.IP != "" && p.IP != p.Host
		skipTCP := p.ReverseProxy && pinnedProto != "tcp" && proxiedDomain && hasIP
		legProtos := protos
		if p.ReverseProxy && pinnedProto == "" && proxiedDomain {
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
			if (pinnedProto == "ws" || pinnedProto == "grpc") && proxiedDomain {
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

// isDefinitive reports whether err belongs to the no-failover class:
// identity, auth, busy, protocol refusals, and ack-gated run failures
// (spec §6.3 — identical on every transport).
func isDefinitive(err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, ErrServerIdentity) && !errors.Is(err, ErrServerIdentityDomain),
		errors.Is(err, ErrServerBusy),
		errors.Is(err, ErrAuthRejected),
		errors.Is(err, ErrNotAuthorized),
		errors.Is(err, ErrEnrollmentClosed),
		errors.Is(err, ErrShellHTTP),
		errors.Is(err, ErrUnsupportedProtocol),
		errors.Is(err, context.Canceled):
		return true
	}
	var ri *RunInterruptedError
	return errors.As(err, &ri)
}

// isProxyDenied reports whether a transport failed because an HTTP(S) front
// refused it (Cloudflare's 403 on non-browser upgrades) rather than because
// the server is down — the only case where the wsn fallback is worthwhile.
func isProxyDenied(err error) bool {
	if err == nil {
		return false
	}
	if status.Code(err) == codes.PermissionDenied {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "got 403") || strings.Contains(s, "status code 403") || strings.Contains(s, "403 forbidden")
}

// attemptTimeout bounds one TCP/TLS/ws dial (connect + handshake) so a
// blackholed path fails over instead of hanging the whole walk — grpc in
// particular waits on its own state machine with no other deadline. Run
// streams are NOT bounded by this (commands may run for hours).
// Test-overridable. ponytail: 10s covers slow links; lower it if false
// "unreachable" reports appear on slow first attempts.
var attemptTimeout = 10 * time.Second

// lastGood remembers the successful pair per profile so the next walk tries
// it first instead of re-paying every failed leg (the TUI re-dials per
// command). ponytail: process-lifetime only — a stale pair costs one
// attemptTimeout at worst before the canonical order resumes.
var lastGood sync.Map // profile ID → dialPair

// promoteLastGood returns pairs with the profile's remembered successful
// pair moved to the front (no-op when there is none or it is not in the
// walk — e.g. after a profile edit or a protocol filter).
func promoteLastGood(p vault.Profile, pairs []dialPair) []dialPair {
	if p.ID == "" {
		return pairs
	}
	v, ok := lastGood.Load(p.ID)
	if !ok {
		return pairs
	}
	good, ok := v.(dialPair)
	if !ok || len(pairs) == 0 || pairs[0] == good {
		return pairs
	}
	// Audit M-1: on a reverse-proxy profile a TLS-carried domain success is
	// not promoted — re-routing every later command through the front would
	// re-expose those sessions to it. wsn-first stays the default there.
	if p.ReverseProxy && good.Proto != "wsn" && good.Addr == p.Host && p.Host != p.IP {
		return pairs
	}
	for i, pr := range pairs {
		if pr == good {
			out := make([]dialPair, 0, len(pairs))
			out = append(out, good)
			out = append(out, pairs[:i]...)
			out = append(out, pairs[i+1:]...)
			return out
		}
	}
	return pairs
}

// withFailover walks pairs through fn until one (address, protocol) pair
// succeeds. Transport-class failures trigger onNotice and the walk
// continues; definitive errors return immediately; an exhausted walk
// returns the last transport cause (spec §6.3). fn receives a copy of the
// profile with Connect pinned to the pair's address. Dial attempts bound
// themselves with attemptTimeout (dial helpers) — a run fn may stream
// for hours, so the walk itself adds no deadline. A remembered success
// (lastGood) is tried first.
func withFailover(ctx context.Context, p vault.Profile, pairs []dialPair,
	onNotice func(proto string, cause error, next string),
	fn func(ctx context.Context, p vault.Profile, proto string) error) (string, error) {
	pairs = promoteLastGood(p, pairs)
	// A pinned walk carries exactly one non-fallback protocol; the derived
	// flag keeps the raw-cause contract without threading the pin through.
	pinned := true
	seenProto := ""
	for _, pr := range pairs {
		if pr.onlyAfterProxyDenied {
			continue
		}
		if seenProto != "" && seenProto != pr.Proto {
			pinned = false
			break
		}
		seenProto = pr.Proto
	}
	var last error
	for i, pair := range pairs {
		if err := ctx.Err(); err != nil {
			return pair.Proto, err
		}
		// The wsn fallback rides only on a proxy 403 from the pinned
		// attempt immediately before it.
		if pair.onlyAfterProxyDenied && !isProxyDenied(last) {
			continue
		}
		p2 := p
		if pair.Addr == p.IP && p.IP != p.Host {
			p2.Connect = "ip"
		} else {
			p2.Connect = "domain"
		}
		err := fn(ctx, p2, pair.Proto)
		if err == nil {
			if p.ID != "" {
				lg := pair
				lg.onlyAfterProxyDenied = false
				lastGood.Store(p.ID, lg)
			}
			return pair.Proto, nil
		}
		if isDefinitive(err) {
			return pair.Proto, err
		}
		// Pinned to one protocol: surface the raw transport cause (not
		// ErrUnreachable) so callers fail fast. The wsn fallback, when
		// appended, is still attempted first.
		next, more := nextAttempt(pairs, i, err)
		if pinned && !more {
			return pair.Proto, err
		}
		if onNotice != nil {
			onNotice(pair.Proto, err, next)
		}
		last = err
	}
	if last == nil {
		last = ErrUnreachable
	}
	return "", fmt.Errorf("%w: %w", ErrUnreachable, last)
}

// nextAttempt returns the next eligible protocol after index i and whether
// one exists. A wsn fallback only counts when cause was a proxy rejection.
func nextAttempt(pairs []dialPair, i int, cause error) (string, bool) {
	for j := i + 1; j < len(pairs); j++ {
		if pairs[j].onlyAfterProxyDenied && !isProxyDenied(cause) {
			continue
		}
		return pairs[j].Proto, true
	}
	return "", false
}

// NoticeMessage renders one failover notice (spec §6.3/§7): callers print
// it verbatim.
func NoticeMessage(proto string, cause error, next string) string {
	var b strings.Builder
	b.WriteString(proto)
	b.WriteString(" unreachable (")
	b.WriteString(cause.Error())
	b.WriteString(")")
	if next != "" {
		b.WriteString("; trying ")
		b.WriteString(next)
		b.WriteString("…")
	} else {
		b.WriteString("; giving up")
	}
	return b.String()
}

// ExitCode maps terminal errors onto the CLI exit classes (spec §7):
// generic 1; unreachable/busy/protocol refusals 2; auth/identity 3;
// file-too-large 4; ack-gated run failure 5; interrupt 130.
func ExitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, context.Canceled):
		return 130
	case errors.Is(err, ErrFileTooLarge):
		return 4
	case errors.Is(err, ErrServerIdentity),
		errors.Is(err, ErrAuthRejected),
		errors.Is(err, ErrNotAuthorized),
		errors.Is(err, ErrEnrollmentClosed):
		return 3
	case errors.Is(err, ErrServerBusy),
		errors.Is(err, ErrUnreachable),
		errors.Is(err, ErrShellHTTP),
		errors.Is(err, ErrUnsupportedProtocol):
		return 2
	default:
		var ri *RunInterruptedError
		if errors.As(err, &ri) {
			return ri.ExitCode()
		}
		return 1
	}
}

// errUnsupported wraps a pinned/preferred protocol we cannot dial.
func errUnsupported(proto string) error {
	return fmt.Errorf("%w: %q", ErrUnsupportedProtocol, proto)
}
