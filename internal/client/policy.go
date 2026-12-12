package client

import (
	"sync/atomic"

	"vpscontroller/internal/netresolve"
)

// TLSProfile selects the TLS ClientHello used by the WebSocket carriages.
type TLSProfile int

const (
	// TLSProfileAuto uses the browser-shaped hello on wss legs whose
	// certificate identity is a DNS name, and the standard library
	// otherwise (spec §2).
	TLSProfileAuto TLSProfile = iota
	// TLSProfileNative keeps the pre-hardening standard library hello.
	TLSProfileNative
	// TLSProfileBrowser forces the browser-shaped hello wherever a DNS
	// identity exists.
	TLSProfileBrowser
)

// ECHMode selects whether Encrypted Client Hello is fetched and required.
// It is the netresolve enum aliased here (and in browsertls) so all three
// packages share one type with no import cycle.
type ECHMode = netresolve.ECHMode

const (
	ECHAuto = netresolve.ECHAuto
	ECHOn   = netresolve.ECHOn
	ECHOff  = netresolve.ECHOff
)

// Policy is the process-wide transport hardening configuration. It is set
// once by the CLI from per-command flags and read by the dialers; an unset
// policy is the safe default (spec §7).
type Policy struct {
	TLS            TLSProfile
	ECH            ECHMode
	AllowCleartext bool
}

var transportPolicy atomic.Pointer[Policy]

// SetPolicy installs p for this process. Commands are one-shot processes, so
// there is no need to restore a previous policy; tests do so explicitly.
func SetPolicy(p Policy) { transportPolicy.Store(&p) }

// CurrentPolicy returns the active policy, or its zero value when none was
// set (auto TLS, auto ECH, no cleartext).
func CurrentPolicy() Policy {
	if p := transportPolicy.Load(); p != nil {
		return *p
	}
	return Policy{}
}
