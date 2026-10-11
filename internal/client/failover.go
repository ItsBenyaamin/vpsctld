package client

import (
	"context"
	"errors"
	"fmt"
	"strings"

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

// canonicalProtos is the failover ladder after the profile preference
// (spec §6.3): preferred first, then this list, deduped.
var canonicalProtos = []string{"tcp", "ws", "grpc", "wsn", "http", "udp"}

// failoverOrder returns the protocols to attempt: pinned → [X] only
// (disables failover, spec §6.3); else the profile preference first,
// then the canonical ladder with duplicates removed.
func failoverOrder(profileProto, pinned string) []string {
	if pinned != "" {
		return []string{pinned}
	}
	order := make([]string, 0, len(canonicalProtos)+1)
	if profileProto != "" {
		order = append(order, profileProto)
	}
	for _, proto := range canonicalProtos {
		seen := false
		for _, p := range order {
			if p == proto {
				seen = true
				break
			}
		}
		if !seen {
			order = append(order, proto)
		}
	}
	return order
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
		errors.Is(err, ErrUnsupportedProtocol):
		return true
	}
	var ri *RunInterruptedError
	return errors.As(err, &ri)
}

// withFailover walks order through fn until one protocol succeeds.
// Transport-class failures trigger onNotice(proto, cause, next) and the
// walk continues; definitive errors return immediately; an exhausted
// order returns the last transport cause (spec §6.3).
func withFailover(ctx context.Context, p vault.Profile, pinned string,
	onNotice func(proto string, cause error, next string),
	fn func(ctx context.Context, proto string) error) (string, error) {
	return withFailoverOrder(ctx, failoverOrder(p.Protocol, pinned), onNotice, fn)
}

// withFailoverOrder is withFailover over a precomputed order — shell
// derives its own (no http: one-shot, no PTY).
func withFailoverOrder(ctx context.Context, order []string,
	onNotice func(proto string, cause error, next string),
	fn func(ctx context.Context, proto string) error) (string, error) {
	var last error
	for i, proto := range order {
		err := fn(ctx, proto)
		if err == nil {
			return proto, nil
		}
		if isDefinitive(err) {
			return proto, err
		}
		// Pinned to a single protocol: surface the raw transport cause
		// (not ErrUnreachable) so callers can match sentinels like
		// ErrUDPHandshake and fail fast without re-walking.
		if len(order) == 1 {
			return proto, err
		}
		next := ""
		if i+1 < len(order) {
			next = order[i+1]
		}
		if onNotice != nil {
			onNotice(proto, err, next)
		}
		last = err
	}
	return "", fmt.Errorf("%w: %v", ErrUnreachable, last)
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
// file-too-large 4; ack-gated run failure 5.
func ExitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrFileTooLarge):
		return 4
	case errors.Is(err, ErrServerIdentity),
		errors.Is(err, ErrAuthRejected),
		errors.Is(err, ErrNotAuthorized),
		errors.Is(err, ErrEnrollmentClosed):
		return 3
	case errors.Is(err, ErrServerBusy),
		errors.Is(err, ErrUnreachable),
		errors.Is(err, ErrUDPHandshake),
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
	return fmt.Errorf("%w: %s", ErrUnsupportedProtocol, proto)
}
