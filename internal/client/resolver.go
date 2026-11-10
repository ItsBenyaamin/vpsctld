package client

import (
	"fmt"

	"vpscontroller/internal/netresolve"
	"vpscontroller/internal/vault"
)

// ResolverConfig merges stored DNS settings with per-run flag overrides. An
// empty override keeps the stored value; an empty stored value keeps the
// resolver's proven defaults.
func ResolverConfig(s vault.Settings, mode, rawURL, serverName, host, bootstrap string) netresolve.Config {
	pick := func(flag, stored string) string {
		if flag != "" {
			return flag
		}
		return stored
	}
	return netresolve.ConfigFrom(
		pick(mode, s.DNSMode),
		pick(rawURL, s.DoHURL),
		pick(serverName, s.DoHServerName),
		pick(host, s.DoHHost),
		pick(bootstrap, s.DoHBootstrap),
	)
}

// ParseECH maps the stored/flag spelling onto the policy enum. Empty means
// auto, so an unset vault field keeps the hardened default.
func ParseECH(s string) (ECHMode, error) {
	switch s {
	case "", "auto":
		return ECHAuto, nil
	case "on":
		return ECHOn, nil
	case "off":
		return ECHOff, nil
	default:
		return ECHAuto, fmt.Errorf("ECH must be auto, on or off (got %q)", s)
	}
}

// SetECHMode changes only the ECH policy, preserving the TLS profile and
// cleartext choice installed by the command that started this process.
func SetECHMode(m ECHMode) {
	p := CurrentPolicy()
	p.ECH = m
	SetPolicy(p)
}
