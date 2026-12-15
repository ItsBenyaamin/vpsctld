package main

import (
	"fmt"
	"io"

	"vpscontroller/internal/clihelp"
)

// usageText is the full `vpsctld --help` body.
const usageText = `vpsctld — VPS emergency-access daemon

USAGE
  vpsctld <command> [flags]

SETUP (run as root on the server)
  init          Create the data directory, CA, server certificate, Noise
                key, verifier, config, and the client.enroll file,
                encrypted with the connection passphrase.
                Refuses to overwrite without --force. --interactive
                (alias -i) steps through every setting with prompts.
                --ws-path sets the
                WebSocket upgrade path (default /ws). --max-sessions,
                --max-connections, --max-connections-per-ip, and
                --max-handshakes set the server limits (defaults 1, 128,
                4, 16). --protocol (empty or all = all five transports
                listen and enrolled clients auto-ladder) names a single
                transport (tcp/ws/grpc/wsn/http): the server then listens
                ONLY on it and enrolled clients pin strictly to it (a
                per-invocation client --protocol overrides it for one run).
                It is stored in the config and enrollment file; change it
                later with ` + "`vpsctld config --protocol`" + ` (all clears
                the pin). Configs written by older builds carry
                default_protocol:"tcp", which now literally means tcp-only
                — clear it with config --protocol all to restore all five.
                --hardened enables hardened AEAD framing for clients that
                support it. --data-dir selects the data directory
                (default /etc/vpsctld) and --out selects where the
                enrollment file is written (default
                <data-dir>/client.enroll). Most other commands also accept
                --data-dir.

  install       Write the systemd unit and enable --now the daemon.

  server        Run the daemon in the foreground (systemd does this for
                you after ` + "`install`" + `).

  config        Edit config.json in place (--ws-path, --protocol, the
                four --max-* limits, and --hardened/--no-hardened for
                hardened AEAD framing — the two are mutually exclusive),
                and remind you to restart. --protocol takes a transport
                name (tcp/ws/grpc/wsn/http) for single-protocol listening,
                or all to listen on all five and clear any pin. A WebSocket
                path or protocol change also regenerates client.enroll;
                limits do not affect clients. The daemon reads the config
                at startup; clients and any proxy must match the path.

  enroll-file   Re-emit client.enroll from the stored config and keys
                (--out selects the destination path; default
                <data-dir>/client.enroll). Prompts for the connection
                passphrase, then encrypts the file with it. Run this
                after renew or an address change.

LIFECYCLE
  renew         Re-sign the server certificate (1 year) from the stored
                key. Never touches client certificates. Passing
                --host or --ip updates the config first, then re-signs
                with the new SAN — the supported way to change the
                advertised address without a full re-init.

  revoke        Remove a device from the allowlist by name
                (--name <device>, required).

  enrollment    Show the enrollment window state and the authorized
                devices.

  stop          Stop the daemon: disable --now the systemd unit and
                kill any leftover foreground ` + "`vpsctld server`" + ` process.

  purge         Stop the daemon, remove the unit and the data directory
                (every server secret — CA, keys, config — and the
                encrypted client.enroll). Asks for confirmation. The
                binary stays; use uninstall to remove that too.

  uninstall     purge, plus delete the vpsctld binary itself. Asks for
                confirmation.

  version       Print the version.

  help          Print this text.

ADDRESS MODEL
  init takes a domain (--host), a public IP (--ip), and whether the
  domain is reachable through a reverse proxy (--reverse-proxy).
  The server certificate's SAN carries BOTH addresses, so a client can
  dial either one and validate the same cert:

    domain + reverse-proxy   clients prefer the domain, fall back to IP
    IP only (no domain)      clients dial the IP directly
    domain, no reverse proxy clients prefer the IP, fall back to domain

  Two dial rules, one port number. --port (default 443) is what the
  daemon binds and what clients dial on the IP; with --reverse-proxy
  the DOMAIN dials 443 instead — the proxy's standard port. So forward
  443 → <bind>:<port> in nginx, and open --port in the firewall so the
  direct-IP dial keeps working. Without a proxy both addresses dial
  --port. A loopback bind with no proxy in front is unreachable by
  construction.

  When an enroll file carries both addresses, vpsctl setup asks which
  one to prefer instead of assuming — but the dial still tries the other
  address on failure (a domain identity failure continues to the IP).

LIMITS
  max_sessions          authenticated sessions server-wide (default 1)
  max_connections       pre-auth connections server-wide (default 128)
  max_connections_per_ip  pre-auth connections per non-loopback IP
                        (default 4; loopback shares one bucket)
  max_handshakes        concurrent classification/handshake windows
                        (default 16)

  Limits apply after a daemon restart. Change them with init flags or
  ` + "`vpsctld config --max-sessions 2`" + `.

EXAMPLES
  vpsctld init --host edge.example.com --ip 203.0.113.7 --reverse-proxy
      Set up behind a front that calls back into this host's 443: the
      domain goes through the proxy, the IP dials 443 directly.

  vpsctld init --host edge.example.com --ip 203.0.113.7 --reverse-proxy
      --port 8443 --bind 127.0.0.1
      Nginx already owns 443 on this box — forward 443 to
      127.0.0.1:8443. The direct-IP dial then needs 8443 reachable;
      drop --bind 127.0.0.1 (and open the firewall) to keep it alive.

  vpsctld init --host 203.0.113.7 --port 8443
      Set up with no reverse proxy, clients dial the IP directly.

  vpsctld init -i
      Step through every setting with prompts, one question at a time.

  vpsctld init --gen-passphrase
      Generate a 24-character connection passphrase and print it once.

  vpsctld renew --host new.example.com
      Change the advertised domain and re-sign the server cert. Re-run
      enroll-file afterwards and hand the new file to clients.

  vpsctld enroll-file --out /tmp/client.enroll
      Re-emit the encrypted bootstrap file somewhere you can fetch it
      (it prompts for the connection passphrase).
`

// printUsage writes the full help to w.
func printUsage(w io.Writer) {
	fmt.Fprint(w, clihelp.Render(usageText,
		"USAGE", "SETUP", "LIFECYCLE", "ADDRESS MODEL", "EXAMPLES"))
}
