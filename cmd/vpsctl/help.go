package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Help styling (design review 2026-10-11): bold for section headings, dim
// for the flag/equation gloss, plain for the prose. lipgloss prints plain
// text when stdout is not a TTY or NO_COLOR is set, so this stays safe to
// pipe.
var (
	helpHead = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	helpFlag = lipgloss.NewStyle().Foreground(lipgloss.Color("39"))
	helpCode = lipgloss.NewStyle().Foreground(lipgloss.Color("78"))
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
  Exit codes follow spec §7: 2 unreachable/busy, 3 auth or identity,
  4 file too large, 5 command executed but the connection dropped.

ADDRESS SELECTION
  A profile stores both the domain and the public IP of its server.
  By default the domain is preferred when the server is reverse-proxied,
  otherwise the IP. If the preferred address fails, the other is tried
  automatically before giving up. --connect pins one for that invocation.

COMMANDS
  setup       Enroll a device against a server's client.enroll file.
              Verifies the CA/Noise fingerprints (H3), then stores the
              device key, certificate, and profile in the vault (0600).

  shell       Open an interactive shell on the server. Reconnects on
              drop while you are still typing (up to 10 attempts).

  run         Run one command on the server and stream stdout back.
              Everything after -- is the remote command line.

  put         Upload a file. sha256 is verified on both ends.

  get         Download a file. sha256 is verified on both ends.

  renew       Re-sign this device's certificate, keeping the same serial
              and public key (H5). Run it before the 1-year expiry.

  set         Edit a stored profile: --ws-path, --ip, --port,
              --reverse-proxy, --dial-host. The WebSocket path must match
              the server; --host is the cert identity and is not editable.

  export      Write the vault to an encrypted .vpx bundle for backup or
              transfer to another machine.

  import      Restore a vault from a .vpx bundle.

  passwd      Change the local vault's password (re-encrypts in place).

  sync        Sync two vaults over the LAN (serve on one side, join on
              the other). No server involved.

  purge       Delete the local vault — every profile, device private
              key, and session. Asks for confirmation and prints the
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

  vpsctl run --profile laptop -- df -h /
      Report remote disk usage.

  vpsctl put --profile laptop ./backup.tar.gz
      Upload to the server's working directory.

  vpsctl get --profile laptop /var/log/syslog ./syslog
      Download a remote file to a local path.

  vpsctl sync serve --bind 192.168.1.10
      Listen for a LAN vault sync on one address only.

  vpsctl sync join 192.168.1.10:8765
      Pull a vault from a peer on the LAN.
`

// printUsage writes the full help to w.
func printUsage(w io.Writer) {
	fmt.Fprint(w, styledUsage(usageText))
}

// styledUsage applies the help palette. It is a separate function so tests
// can assert on the plain-text shape without depending on terminal color.
func styledUsage(s string) string {
	if !termIsTTY(os.Stdout) {
		return s
	}
	var b strings.Builder
	for _, line := range strings.SplitAfter(s, "\n") {
		switch {
		case strings.HasPrefix(line, "USAGE"),
			strings.HasPrefix(line, "AUTHENTICATION"),
			strings.HasPrefix(line, "ADDRESS SELECTION"),
			strings.HasPrefix(line, "COMMANDS"),
			strings.HasPrefix(line, "EXAMPLES"):
			b.WriteString(helpHead.Render(strings.TrimRight(line, "\n")) + "\n")
		case strings.HasPrefix(line, "  "):
			// Indented block: bold the first word (command or example), leave
			// the rest plain. Splitting prose on whitespace would mangle
			// sentences, so the gloss colour only marks real headings.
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

// termIsTTY reports whether w is a terminal. Kept tiny and local: the help
// path runs before any vault or network code, so it must not import client.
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
