package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Help styling (design review 2026-10-11): bold for section headings, dim
// for the command gloss. lipgloss prints plain text when stdout is not a
// TTY or NO_COLOR is set, so this stays safe to pipe.
var (
	helpHead = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	helpFlag = lipgloss.NewStyle().Foreground(lipgloss.Color("39"))
	helpCode = lipgloss.NewStyle().Foreground(lipgloss.Color("78"))
)

// usageText is the full `vpsctld --help` body.
const usageText = `vpsctld — VPS emergency-access daemon

USAGE
  vpsctld <command> [flags]

SETUP (run as root on the server)
  init          Create the data directory, CA, server certificate, Noise
                key, verifier, config, and the public client.enroll file.
                Refuses to overwrite without --force. --ws-path sets the
                WebSocket upgrade path (default /ws). --max-sessions,
                --max-connections, --max-connections-per-ip, and
                --max-handshakes set the server limits (defaults 1, 128,
                4, 16).

  install       Write the systemd unit and enable --now the daemon.

  server        Run the daemon in the foreground (systemd does this for
                you after ` + "`install`" + `).

  config        Edit config.json in place (--ws-path and the four
                --max-* limits), and remind you to restart. A WebSocket
                path change also regenerates client.enroll; limits do not
                affect clients. The daemon reads the config at startup;
                clients and any proxy must match the path.

  enroll-file   Re-emit client.enroll from the stored config and keys.
                Run this after renew or an address change.

LIFECYCLE
  renew         Re-sign the server certificate (1 year) from the stored
                key. Never touches client certificates (H5). Passing
                --host or --ip updates the config first, then re-signs
                with the new SAN — the supported way to change the
                advertised address without a full re-init.

  revoke        Remove a device from the allowlist by name.

  enrollment    Show the enrollment window state and the authorized
                devices.

  stop          Stop the daemon: disable --now the systemd unit and
                kill any leftover foreground ` + "`vpsctld server`" + ` process.

  purge         Stop the daemon, remove the unit and the data directory
                (every server secret — CA, keys, config, client.enroll).
                Asks for confirmation. The binary stays; use
                uninstall to remove that too.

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
  one to dial instead of assuming — a domain that resolves elsewhere
  fails as a cert identity error and never falls back to the IP.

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
      Re-emit the public bootstrap file somewhere you can fetch it.
`

// printUsage writes the full help to w.
func printUsage(w io.Writer) {
	fmt.Fprint(w, styledUsage(usageText))
}

// styledUsage applies the help palette. Split out so tests can assert on
// the plain-text shape without depending on terminal colour.
func styledUsage(s string) string {
	if !termIsTTY(os.Stdout) {
		return s
	}
	var b strings.Builder
	for _, line := range strings.SplitAfter(s, "\n") {
		switch {
		case strings.HasPrefix(line, "USAGE"),
			strings.HasPrefix(line, "SETUP"),
			strings.HasPrefix(line, "LIFECYCLE"),
			strings.HasPrefix(line, "ADDRESS MODEL"),
			strings.HasPrefix(line, "EXAMPLES"):
			b.WriteString(helpHead.Render(strings.TrimRight(line, "\n")) + "\n")
		case strings.HasPrefix(line, "  "):
			// Indented block: bold the first word (command or example), leave
			// the rest plain so prose is not mangled.
			body := strings.TrimRight(line[2:], "\n")
			nl := "\n"
			if !strings.HasSuffix(line, "\n") {
				nl = ""
			}
			head, rest, found := strings.Cut(body, " ")
			if found {
				b.WriteString("  " + helpFlag.Render(head) + " " + rest + nl)
			} else {
				b.WriteString("  " + helpCode.Render(body) + nl)
			}
		default:
			b.WriteString(line)
		}
	}
	return b.String()
}

// termIsTTY reports whether w is a terminal.
func termIsTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
