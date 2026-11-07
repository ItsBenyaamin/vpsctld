// Package browsertls opens TLS connections whose ClientHello is shaped like
// a desktop Chrome browser. It is the only package that imports uTLS; the
// rest of the client talks to it through Config/Dial so the dependency can be
// removed without touching the transports (design 2026-11-07 §2).
package browsertls

import (
	"fmt"

	utls "github.com/refraction-networking/utls"
)

// alpnHTTP11 is the only protocol offered: a WebSocket upgrade is an
// HTTP/1.1 exchange, and offering h2 would let a front select a protocol on
// which a plain Upgrade cannot be spoken (design §2).
var alpnHTTP11 = []string{"http/1.1"}

// chromeSpec builds a fresh Chrome-shaped ClientHelloSpec. The returned spec
// must never be shared across dials: uTLS mutation is not concurrency-safe,
// and every handshake should get its own GREASE/order state.
func chromeSpec() (*utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return nil, fmt.Errorf("chrome clienthello spec: %w", err)
	}
	seen := false
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = append([]string(nil), alpnHTTP11...)
			seen = true
		}
	}
	if !seen {
		// A preset without ALPN would leave Config.NextProtos in charge,
		// which still offers http/1.1; append one to keep the shape
		// explicit and stable across uTLS versions.
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: append([]string(nil), alpnHTTP11...)})
	}
	return &spec, nil
}
