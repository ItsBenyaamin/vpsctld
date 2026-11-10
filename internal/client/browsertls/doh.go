package browsertls

import (
	"context"
	"time"

	"vpscontroller/internal/netresolve"
)

// LookupHTTPSECH fetches the HTTPS RR for name through the process resolver
// (DoH by default, system when configured) and returns the ECHConfigList and
// record TTL. A successful answer without ECH returns (nil, 0, nil): that is
// a fact, not a failure, so ECHOn can distinguish "unavailable" from
// "unreachable".
func LookupHTTPSECH(ctx context.Context, name string) ([]byte, time.Duration, error) {
	return netresolve.ECH(ctx, name)
}
