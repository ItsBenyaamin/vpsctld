package client

import "sync/atomic"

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
type ECHMode int

const (
	// ECHAuto uses ECH when the HTTPS RR provides it and falls back
	// silently when it does not (spec §3).
	ECHAuto ECHMode = iota
	// ECHOn requires ECH to be fetched and accepted.
	ECHOn
	// ECHOff never looks up or offers ECH.
	ECHOff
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
