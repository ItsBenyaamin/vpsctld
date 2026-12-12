package browsertls

import (
	"context"
	"fmt"
	"sync"
	"time"

	"vpscontroller/internal/netresolve"
)

// ECH records are cached in memory for the process lifetime. Positive
// entries follow the record TTL clamped to [60s, 1h]; negative entries live
// for 60 s so a blocked DoH resolver costs one stall per minute, not one per
// dial (design §3).
const (
	echMinTTL = 60 * time.Second
	echMaxTTL = time.Hour
	echNegTTL = 60 * time.Second
)

type echEntry struct {
	cfg     []byte
	err     error // set for a cached negative result
	expires time.Time
}

var (
	echMu    sync.Mutex
	echCache = make(map[string]echEntry)

	// Injected by tests.
	echNow    = time.Now
	echLookup = netresolve.ECH
)

// ECHConfigFor returns an ECHConfigList for name according to mode, using the
// process-wide cache. ECHOff performs no I/O. ECHOn turns "unavailable" and
// "unreachable" into errors; ECHAuto treats both as "no ECH" (design §3).
func ECHConfigFor(ctx context.Context, name string, mode ECHMode) ([]byte, error) {
	if mode == ECHOff {
		return nil, nil
	}
	if cfg, ok, err := cachedECH(name, mode); ok {
		return cfg, err
	}
	cfg, ttl, err := echLookup(ctx, name)
	if err != nil {
		if ctx.Err() == nil {
			storeECH(name, echEntry{err: err, expires: echNow().Add(echNegTTL)})
		}
		if mode == ECHOn {
			return nil, fmt.Errorf("ech required for %s: %w", name, err)
		}
		netresolve.Debugf("ech lookup for %s failed (%v); continuing without ech", name, err)
		return nil, nil
	}
	storeECH(name, echEntry{cfg: cfg, expires: echNow().Add(clampECHTTL(ttl))})
	if mode == ECHOn && len(cfg) == 0 {
		return nil, fmt.Errorf("ech required for %s but no HTTPS ECH record is published", name)
	}
	return cfg, nil
}

func cachedECH(name string, mode ECHMode) ([]byte, bool, error) {
	echMu.Lock()
	entry, ok := echCache[name]
	echMu.Unlock()
	if !ok || !echNow().Before(entry.expires) {
		return nil, false, nil
	}
	if entry.err != nil {
		if mode == ECHOn {
			return nil, true, fmt.Errorf("ech required for %s: %w", name, entry.err)
		}
		return nil, true, nil
	}
	if mode == ECHOn && len(entry.cfg) == 0 {
		return nil, true, fmt.Errorf("ech required for %s but no HTTPS ECH record is published", name)
	}
	return entry.cfg, true, nil
}

func storeECH(name string, entry echEntry) {
	echMu.Lock()
	echCache[name] = entry
	echMu.Unlock()
}

func clampECHTTL(ttl time.Duration) time.Duration {
	if ttl < echMinTTL {
		return echMinTTL
	}
	if ttl > echMaxTTL {
		return echMaxTTL
	}
	return ttl
}
