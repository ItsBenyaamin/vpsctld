package main

import (
	"fmt"
	"io"

	"vpscontroller/internal/clihelp"
)

// usageText is the full `vpsctl --help` body. Kept as one literal so the
// ordering of commands stays obvious and grep-able.
const usageText = `vpsctl — emergency access client for your VPS

USAGE
  vpsctl <command> [flags] [args]
  vpsctl                     launch the full-screen TUI

AUTHENTICATION
  Every command that reaches a server unlocks the encrypted vault first.
  The vault password is prompted once per invocation; the connection
  passphrase is stored inside the vault and never prompted again.
  Exit codes: 1 other errors, 2 unreachable/busy, 3 auth or identity,
  4 file too large, 5 command executed but the connection dropped,
  130 interrupted.

ADDRESS SELECTION
  A profile stores both the domain and the public IP of its server.
  By default the domain is preferred when the server is reverse-proxied,
  otherwise the IP. If the preferred address fails, the other is tried
  automatically before giving up. --connect pins one for that invocation.

  --dial-host <addr> is stronger: it dials exactly that address (a
  DNS-spoof / bad-egress escape) while the certificate is still verified
  against the enrolled domain. It applies to setup, shell, run, put and
  get for that one invocation; "vpsctl set --dial-host" stores it in the
  profile. The port is 443 and SNI stays the profile's Host, so an origin
  fronted by nginx works even when the public DNS points elsewhere.
  Write host:port to dial a non-standard port instead of 443. A pasted
  URL (https://host/…) is reduced to its host at setup/set; a URL already
  stored in a profile is refused, not guessed at.

TRANSPORT HARDENING
  WebSocket sessions over TLS now present a browser-shaped ClientHello
  and, when the zone publishes it, encrypt the server name with ECH.
  The secure defaults need no flags:

  --tls-profile auto|native|browser
              auto (default) uses the browser hello on named wss legs and
              the standard library elsewhere; native restores the old
              behavior; browser forces uTLS where a DNS identity exists.
  --ech auto|on|off
              vault setting, else auto: uses Encrypted Client Hello when DNS publishes
              it and falls back silently; on requires it; off only skips
              the ECH fetch — address resolution still uses the resolver
              below (--dns system is what skips DNS-over-HTTPS entirely).
  --dns auto|doh|system
              DNS resolver (default: the vault setting). auto queries
              DNS-over-HTTPS first and falls back to the system resolver;
              doh never falls back; system skips DNS-over-HTTPS (and ECH).
  --doh-url <url>
              DNS-over-HTTPS endpoint URL (default: the vault setting).
  --doh-server-name <host>
              TLS server name for the DNS-over-HTTPS endpoint
              (built-in endpoint default: 8.8.8.8; custom endpoint: the URL host).
  --doh-host <host>
              HTTP Host header for the DNS-over-HTTPS endpoint
              (built-in endpoint default: dns.google; custom endpoint: the URL host).
  --doh-bootstrap <host[:port]>
              Address to dial for DNS-over-HTTPS without a DNS lookup
              (built-in endpoint default: 8.8.8.8:443; custom endpoint: the URL host).
  --protocol <tcp|ws|grpc|wsn|http>
              Pin one protocol for this invocation, overriding the
              profile's enroll-mandated protocol; disables the normal
              auto-failover walk (exception: a CLI-pinned ws/grpc on a
              proxied domain may still continue as wsn after a proxy
              rejection). When the flag is absent, an enroll-mandated
              protocol (from vpsctld init --protocol) applies strictly —
              only that transport is used.
  --allow-cleartext
              ws:// attempts are disabled by default so the WebSocket path
              never crosses the network in clear text. Pass this to restore
              the old wsn cleartext fallbacks (port 80 / the app port) for a
              deployment that has no TLS front.

  The hardening and DNS flags apply to setup, shell, run, put, get and
  renew; --protocol applies where a command offers it. Renew is tcp-only and
  ignores --tls-profile/--ech/--allow-cleartext (the DNS flags still apply).
  They change only the current invocation; nothing is stored in the vault.

COMMANDS
  setup       Enroll a device against a server's client.enroll file.
              Asks for the connection passphrase, which decrypts the
              enrollment file and authenticates enrollment. Verifies the
              CA/Noise fingerprints, then stores the device key,
              certificate, and profile in the vault (0600).

  shell       Open an interactive shell on the server. Reconnects on
              drop while you are still typing (up to 10 attempts).

  run         Run one command on the server and stream stdout back.
              Everything after -- is the remote command line.

  put         Upload a file. sha256 is verified on both ends.
              With --zip a folder is packed into one archive, sent once,
              and extracted into a folder on the server — same name as
              the local one when the destination is a directory.

  get         Download a file. sha256 is verified on both ends.

  renew       Re-sign this device's certificate, keeping the same serial
              and public key. Run it before the 1-year expiry.

  set         Edit a stored profile: --ws-path, --ip, --port,
              --reverse-proxy, --dial-host, --clear-dial-host. The
              WebSocket path must match the server; --host is the cert
              identity and is not editable.

  export      Write the vault to an encrypted .vpx bundle for backup or
              transfer to another machine.

  import      Restore a vault from a .vpx bundle.

  passwd      Change the local vault's password (re-encrypts in place).

  sync        Sync two vaults over the LAN (serve on one side, join on
              the other). No server involved.

  purge       Delete the local vault — every profile and device
              private key. Asks for confirmation and prints the
              exact path first.

  version     Print the version.

  help        Print this text.

EXAMPLES
  vpsctl setup --enroll ./client.enroll \
      --fingerprint <ca-sha256> --noise-fingerprint <noise-sha256>
      Enroll, asserting BOTH fingerprints so nothing is prompted.
      With both a domain and an IP enrolled, setup asks which one
      to dial (pass --connect to skip the question).

  vpsctl setup --enroll ./client.enroll --add
      Enroll this machine as a second device of an existing vault.

  vpsctl shell --connect ip
      Open a shell, dialing the server's IP rather than its domain.

  vpsctl shell --dial-host 203.0.113.7
      Dial that exact address on 443 with the domain as SNI — the escape
      hatch when the network stalls on the app port or public DNS points
      at a proxy that breaks the connection. The certificate is still
      verified against the enrolled domain.

  vpsctl set --profile laptop --dial-host 203.0.113.7
      Store that pin in the profile so every later command uses it.

  vpsctl set --profile laptop --clear-dial-host
      Remove a stored pin (for example one that was a pasted URL) so the
      profile dials its normal domain/IP again.

  vpsctl run --profile laptop -- df -h /
      Report remote disk usage.

  vpsctl put --profile laptop ./backup.tar.gz
      Upload to the server's working directory.

  vpsctl put --profile laptop ./backup.tar.gz /root/backups/
      Upload into a directory — the local file name is kept. Name the
      target explicitly (…/backups/x.tar.gz) to rename it on the way.

  vpsctl put --profile laptop --zip ./myproj /root/apps/
      Zip a folder locally, upload one archive, and extract it on the
      server as /root/apps/myproj. A path naming a new folder
      (/root/apps/myproj2) is used as-is. If the target folder already
      exists the upload is refused before any bytes are sent; add
      --zip-mode merge (keep extras) or --zip-mode replace (swap the
      whole folder) to overwrite.

  vpsctl get --profile laptop /var/log/syslog ./syslog
      Download a remote file to a local path.

  vpsctl sync serve --bind 192.168.1.10
      Listen for a LAN vault sync on one address only.

  vpsctl sync join 192.168.1.10:8765
      Pull a vault from a peer on the LAN.
`

// printUsage writes the full help to w.
func printUsage(w io.Writer) {
	fmt.Fprint(w, clihelp.Render(usageText,
		"USAGE", "AUTHENTICATION", "ADDRESS SELECTION", "COMMANDS", "EXAMPLES"))
}
