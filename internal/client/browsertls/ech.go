package browsertls

import (
	"context"
	"fmt"

	"vpscontroller/internal/netresolve"
)

// echLookup fetches the ECHConfigList for a name. Production uses
// netresolve.ECH, whose cache (TTL-clamped, cleared on Configure) is the
// single ECH cache; browsertls keeps no cache of its own and only needs
// the bytes at dial time. Injected by tests.
var echLookup = netresolve.ECH

// ECHConfigFor returns an ECHConfigList for name according to mode.
// ECHOff performs no I/O. ECHOn turns "unavailable" and "unreachable"
// into errors; ECHAuto treats both as "no ECH".
func ECHConfigFor(ctx context.Context, name string, mode ECHMode) ([]byte, error) {
	if mode == ECHOff {
		return nil, nil
	}
	cfg, _, err := echLookup(ctx, name)
	if err != nil {
		if mode == ECHOn {
			return nil, fmt.Errorf("ech required for %s: %w", name, err)
		}
		netresolve.Debugf("ech lookup for %s failed (%v); continuing without ech", name, err)
		return nil, nil
	}
	if mode == ECHOn && len(cfg) == 0 {
		return nil, fmt.Errorf("ech required for %s but no HTTPS ECH record is published", name)
	}
	return cfg, nil
}
