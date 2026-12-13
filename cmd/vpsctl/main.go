// Command vpsctl is the emergency-access client (headless CLI; the TUI
// launches with no arguments).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/client"
	"vpscontroller/internal/config"
	"vpscontroller/internal/netresolve"
	"vpscontroller/internal/tui"
	"vpscontroller/internal/vault"
)

const version = "0.1.0"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code, err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	// help with no command prints the full reference. `vpsctl` with no
	// arguments still launches the TUI.
	if len(args) > 0 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h") {
		printUsage(stdout)
		return 0, nil
	}
	if len(args) == 0 {
		// TUI — no arguments launches the full-screen app.
		vp, err := client.VaultPath()
		if err != nil {
			return 1, err
		}
		return 0, tui.RunApp(vp)
	}
	switch args[0] {
	case "setup":
		return cmdSetup(args[1:], stdin, stdout)
	case "shell":
		return cmdShell(ctx, args[1:], stdin, stdout, stderr)
	case "run":
		return cmdRun(ctx, args[1:], stdin, stdout, stderr)
	case "put":
		return cmdPut(ctx, args[1:], stdin, stdout, stderr)
	case "get":
		return cmdGet(ctx, args[1:], stdin, stdout, stderr)
	case "renew":
		return cmdRenew(ctx, args[1:], stdin, stdout)
	case "set":
		return cmdSet(args[1:], stdin, stdout)
	case "export":
		return cmdExport(args[1:], stdin, stdout)
	case "import":
		return cmdImport(args[1:], stdin, stdout)
	case "sync":
		return cmdSync(args[1:], stdin, stdout)
	case "purge":
		return cmdPurge(args[1:], stdin, stdout)
	case "passwd":
		return cmdPasswd(args[1:], stdin, stdout)
	case "version":
		fmt.Fprintf(stdout, "vpsctl %s\n", version)
		return 0, nil
	default:
		return 1, fmt.Errorf("unknown command %q — run `vpsctl help` for the full reference", args[0])
	}
}

// fail maps an error onto the exit class and returns it.
func fail(err error) (int, error) { return client.ExitCode(err), err }

// unlock prompts for the vault password and resolves the requested profile
// plus its cached verifier (Argon2id once per CLI invocation).
// connect pins the dial address ("domain"/"ip"/"") and connectDialHost pins a
// single spoofed address, both on the in-memory copy only — never persisted,
// so they cannot leak into the vault or a sync. An explicit --connect also
// drops a stored dial pin for this run: the flag is the operator's choice
// now, and a stale pin must not silently override it.
func unlock(p *client.Prompter, profileName, connect, connectDialHost, echFlag string, dns *dialDNS) (*vault.Store, vault.Profile, []byte, error) {
	s, err := client.OpenVault(p)
	if err != nil {
		return nil, vault.Profile{}, nil, err
	}
	if err := applyResolver(s.Data().Settings, echFlag, dns); err != nil {
		s.Close()
		return nil, vault.Profile{}, nil, err
	}
	prof, _, err := client.FindProfile(s.Data(), profileName)
	if err != nil {
		s.Close()
		return nil, vault.Profile{}, nil, err
	}
	prof.Connect = connect
	prof.ConnectDialHost = connectDialHost
	if connect != "" && connectDialHost == "" {
		prof.DialHostOverride = ""
	}
	// Refuse an unusable stored pin before any target is built: one message
	// naming the profile and the fix beats a failover walk that dials a URL
	// parsed as a hostname.
	if err := client.ValidateProfileDial(prof); err != nil {
		s.Close()
		return nil, vault.Profile{}, nil, err
	}
	return s, prof, authKDF(prof), nil
}

func authKDF(prof vault.Profile) []byte {
	return auth.KDF(string(prof.Passphrase), prof.Salt)
}

// dialDNS holds per-run resolver overrides. Empty values keep the vault's
// stored setting, so `--dns` on the command line is the only thing that
// silently overrides the UI.
type dialDNS struct {
	mode, url, serverName, host, bootstrap string
}

func resolverFlags(fs *flag.FlagSet) *dialDNS {
	d := &dialDNS{}
	fs.StringVar(&d.mode, "dns", "", "DNS resolver: auto|doh|system (default: vault setting)")
	fs.StringVar(&d.url, "doh-url", "", "DoH endpoint URL (default: vault setting)")
	fs.StringVar(&d.serverName, "doh-server-name", "", "DoH TLS server name (default: URL host)")
	fs.StringVar(&d.host, "doh-host", "", "DoH HTTP Host header (default: URL host)")
	fs.StringVar(&d.bootstrap, "doh-bootstrap", "", "DoH bootstrap host[:port] (default: URL host)")
	return d
}

// applyResolver installs the vault's DNS settings plus per-run overrides.
// An explicit --ech wins; otherwise the stored ECH mode is applied after the
// flag pass already installed auto.
func applyResolver(s vault.Settings, echFlag string, dns *dialDNS) error {
	if dns == nil {
		dns = &dialDNS{}
	}
	cfg := client.ResolverConfig(s, dns.mode, dns.url, dns.serverName, dns.host, dns.bootstrap)
	if err := netresolve.Configure(cfg); err != nil {
		return err
	}
	if echFlag != "" {
		return nil
	}
	mode, err := client.ParseECH(s.ECH)
	if err != nil {
		return err
	}
	client.SetECHMode(mode)
	return nil
}

// pinFlag adds the --protocol pin (disables auto-failover).
func pinFlag(fs *flag.FlagSet) *string {
	return fs.String("protocol", "", "pin one protocol {tcp,ws,grpc,wsn,http} — disables auto-failover")
}

// connectFlag adds the --connect address pin: "domain" or "ip". Both stay
// available as fallbacks in the order the other one would have used.
func connectFlag(fs *flag.FlagSet) *string {
	return fs.String("connect", "", "prefer dialing the domain or the ip {domain,ip} — the other stays as fallback")
}

func checkPin(pin string) error {
	switch pin {
	case "", "tcp", "ws", "grpc", "wsn", "http":
		return nil
	default:
		return fmt.Errorf("unsupported protocol: %q", pin)
	}
}

func checkConnect(c string) error {
	switch c {
	case "", "domain", "ip":
		return nil
	default:
		return fmt.Errorf("unsupported connect target: %q (want domain or ip)", c)
	}
}

func dialHostFlag(fs *flag.FlagSet) *string {
	return fs.String("dial-host", "", "dial this address, or host:port, instead of host/ip (cert identity unchanged)")
}

// checkDialHost validates --dial-host: syntax via client.ValidateDialHost,
// plus a resolution check — the pin sends a known name somewhere else (DNS
// override), and a name that resolves nowhere would just burn the dial
// deadline. The PINNED CA still has to accept the certificate, so a wrong
// target fails the handshake rather than silently weakening identity.
func checkDialHost(d string) error {
	if err := client.ValidateDialHost(d); err != nil {
		return err
	}
	if d == "" {
		return nil
	}
	var host string
	if h, _, err := net.SplitHostPort(d); err == nil {
		host = h
	} else {
		// Bare address: a bracketed IPv6 literal lost its port; lookup
		// takes the address without brackets.
		host = client.StripBrackets(d)
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := netresolve.LookupIPv4(ctx, host); err != nil {
		return fmt.Errorf("--dial-host %q does not resolve", d)
	}
	return nil
}

// dialFlags adds the transport-hardening controls shared by every command
// that dials. The defaults are the hardened ones; each flag is an escape
// hatch for a broken path or a rollback.
func dialFlags(fs *flag.FlagSet) (tlsProfile, ech *string, allowCleartext *bool, dns *dialDNS) {
	tlsProfile = fs.String("tls-profile", "auto", "TLS client hello: auto|native|browser")
	ech = fs.String("ech", "", "Encrypted Client Hello: auto|on|off (default: vault setting)")
	allowCleartext = fs.Bool("allow-cleartext", false, "re-enable ws:// fallbacks at the end of the wsn ladder")
	dns = resolverFlags(fs)
	return tlsProfile, ech, allowCleartext, dns
}

// applyDialPolicy validates the hardening flags and installs the process
// policy before any dial happens.
func applyDialPolicy(tlsProfile, ech string, allowCleartext bool) error {
	if err := checkTLSProfile(tlsProfile); err != nil {
		return err
	}
	if err := checkECH(ech); err != nil {
		return err
	}
	profile := client.TLSProfileAuto
	switch tlsProfile {
	case "native":
		profile = client.TLSProfileNative
	case "browser":
		profile = client.TLSProfileBrowser
	}
	echMode, _ := client.ParseECH(ech)
	client.SetPolicy(client.Policy{TLS: profile, ECH: echMode, AllowCleartext: allowCleartext})
	return nil
}

func checkTLSProfile(p string) error {
	switch p {
	case "auto", "native", "browser":
		return nil
	default:
		return fmt.Errorf("--tls-profile must be auto, native or browser (got %q)", p)
	}
}

func checkECH(m string) error {
	_, err := client.ParseECH(m)
	return err
}

// stdinIsTTY reports whether r is an interactive terminal — gates the
// per-invocation dial prompts (pipes and e2e stay prompt-free).
func stdinIsTTY(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// dialPrompt asks for the per-invocation address and protocol when stdin
// is a TTY and the corresponding flag is empty (design: a/d/i + auto).
// Non-TTY returns the flag values unchanged (auto/auto when empty).
func dialPrompt(p *client.Prompter, isTTY bool, connect, pin string) (string, string, error) {
	if !isTTY {
		return connect, pin, nil
	}
	if connect == "" {
		ans, err := p.Line("address [a]uto/[d]omain/[i]p (default a): ")
		if err != nil {
			return connect, pin, err
		}
		switch strings.ToLower(strings.TrimSpace(ans)) {
		case "", "a", "auto":
		case "d", "domain":
			connect = "domain"
		case "i", "ip":
			connect = "ip"
		default:
			return connect, pin, fmt.Errorf("unsupported connect target: %q (want auto, domain, or ip)", ans)
		}
	}
	if pin == "" {
		ans, err := p.Line("protocol [a]uto/tcp/ws/grpc/wsn/http (default a): ")
		if err != nil {
			return connect, pin, err
		}
		switch s := strings.ToLower(strings.TrimSpace(ans)); s {
		case "", "a", "auto":
		case "tcp", "ws", "grpc", "wsn", "http":
			pin = s
		default:
			return connect, pin, fmt.Errorf("unsupported protocol: %q", s)
		}
	}
	return connect, pin, nil
}

func noticePrinter(stderr io.Writer) func(proto string, cause error, next string) {
	return func(proto string, cause error, next string) {
		fmt.Fprintln(stderr, client.NoticeMessage(proto, cause, next))
	}
}

// cmdSession is the per-command connection bundle: the resolved dial pins,
// the unlocked store, the chosen profile, and its verifier — the preamble
// every connecting command shared. The caller owns the store.
type cmdSession struct {
	connect  string
	pin      string
	store    *vault.Store
	profile  vault.Profile
	verifier []byte
}

// openSession resolves the dial pins (--connect/--protocol/--dial-host,
// prompted when stdin is a TTY and the flag is empty — promptDial=false
// skips it, for one-shot transfers and renew), unlocks the vault, and
// selects the profile, deriving the verifier once per invocation (Argon2id,
func openSession(stdin io.Reader, stdout io.Writer, profileFlag, connect, pin, connectDialHost string, promptDial bool, echFlag string, dns *dialDNS) (*cmdSession, error) {
	p := client.NewPrompter(stdin, stdout)
	if promptDial {
		var err error
		connect, pin, err = dialPrompt(p, stdinIsTTY(stdin), connect, pin)
		if err != nil {
			return nil, err
		}
	}
	s, prof, verifier, err := unlock(p, profileFlag, connect, connectDialHost, echFlag, dns)
	if err != nil {
		return nil, err
	}
	// An explicit --protocol (or dial-prompt choice) is the per-invocation
	// override: mark it DialProto so PinnedProto() prefers it over the
	// enroll-mandated prof.Protocol, and so dialPairs treats it as a
	// CLI-sourced pin (proxy-denied wsn appendix allowed). Session-only:
	// prof is a copy and DialProto is never serialized.
	if pin != "" {
		prof.DialProto = pin
	}
	return &cmdSession{connect: connect, pin: pin, store: s, profile: prof, verifier: verifier}, nil
}

// close releases the vault store — the one defer every command wrote.
func (cs *cmdSession) close() { cs.store.Close() }

func cmdSetup(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stdout)
	enroll := fs.String("enroll", "", "path to client.enroll")
	fp := fs.String("fingerprint", "", "expected CA SHA-256 (requires --noise-fingerprint)")
	noiseFP := fs.String("noise-fingerprint", "", "expected Noise SHA-256 (requires --fingerprint)")
	add := fs.Bool("add", false, "enroll this machine as another device")
	connect := connectFlag(fs)
	dialHost := fs.String("dial-host", "", "dial this address for enrollment (cert identity unchanged)")
	tlsProfile, ech, allowCleartext, dns := dialFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if err := applyDialPolicy(*tlsProfile, *ech, *allowCleartext); err != nil {
		return 1, err
	}
	if err := applyResolver(vault.Settings{}, *ech, dns); err != nil {
		return 1, err
	}
	if err := checkConnect(*connect); err != nil {
		return 1, err
	}
	dial, err := client.NormalizeDialHost(*dialHost)
	if err != nil {
		return 1, err
	}
	if err := checkDialHost(dial); err != nil {
		return 1, err
	}
	if err := client.Setup(client.SetupOpts{
		EnrollPath: *enroll, Fingerprint: *fp, NoiseFingerprint: *noiseFP,
		Add: *add, Connect: *connect, DialHost: dial,
		Stdin: stdin, Stdout: stdout,
	}); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "device enrolled")
	return 0, nil
}

// cmdSet edits one stored profile. Host is deliberately absent: it is the
// certificate identity (ServerName/SAN), so changing it needs a server-side
// cert re-mint and a fresh enrollment — not a client edit. Dial host is the
// opposite: it only changes where we dial; the cert identity stays Host.
func cmdSet(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	fs.SetOutput(stdout)
	profile := fs.String("profile", "", "profile name")
	wsPath := fs.String("ws-path", "", "WebSocket upgrade path (must match the server)")
	hostFlag := fs.String("host", "", "cert identity — not editable here")
	ip := fs.String("ip", "", "public IP")
	port := fs.Int("port", 0, "app port")
	reverseProxy := fs.String("reverse-proxy", "", "true/false: the domain sits behind a reverse proxy")
	dialHost := fs.String("dial-host", "", "dial this address instead of host/ip (cert identity unchanged)")
	clearDialHost := fs.Bool("clear-dial-host", false, "remove a stored dial-host pin")
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if *profile == "" {
		return 1, errors.New("usage: vpsctl set --profile <p> [--ws-path /x] [--ip ...] [--port N] [--reverse-proxy bool] [--dial-host addr | --clear-dial-host]")
	}
	if *dialHost != "" && *clearDialHost {
		return 1, errors.New("--dial-host and --clear-dial-host are mutually exclusive")
	}
	if *hostFlag != "" {
		return 1, errors.New("--host is the certificate identity — change it with `vpsctld init --force`/`renew` and re-enroll, not here")
	}
	if *wsPath != "" {
		if err := config.ValidateWSPath(*wsPath); err != nil {
			return 1, err
		}
	}
	if *ip != "" && net.ParseIP(*ip) == nil {
		return 1, fmt.Errorf("--ip %q is not a valid IP address", *ip)
	}
	if *port != 0 && (*port < 1 || *port > 65535) {
		return 1, errors.New("--port must be between 1 and 65535")
	}
	dial := ""
	if *dialHost != "" {
		var err error
		if dial, err = client.NormalizeDialHost(*dialHost); err != nil {
			return 1, err
		}
		if err := checkDialHost(dial); err != nil {
			return 1, err
		}
	}
	var rp bool
	if *reverseProxy != "" {
		var err error
		if rp, err = strconv.ParseBool(*reverseProxy); err != nil {
			return 1, errors.New("--reverse-proxy must be true or false")
		}
	}
	given := *wsPath != "" || *ip != "" || *port != 0 || *reverseProxy != "" || *dialHost != "" || *clearDialHost
	if !given {
		return 1, errors.New("no settings given")
	}

	p := client.NewPrompter(stdin, stdout)
	s, err := client.OpenVault(p)
	if err != nil {
		return fail(err)
	}
	defer s.Close()
	d := s.Data()
	idx := -1
	for i := range d.Profiles {
		if d.Profiles[i].Name == *profile || d.Profiles[i].ID == *profile {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fail(fmt.Errorf("profile not found: %q", *profile))
	}
	pr := &d.Profiles[idx]
	if *wsPath != "" {
		pr.WSPath = *wsPath
	}
	if *ip != "" {
		pr.IP = *ip
	}
	if *port != 0 {
		pr.Port = *port
	}
	if *reverseProxy != "" {
		pr.ReverseProxy = rp
	}
	if *dialHost != "" {
		pr.DialHostOverride = dial
	}
	if *clearDialHost {
		pr.DialHostOverride = ""
	}
	pr.UpdatedAt = time.Now().UTC()
	if err := s.Save(); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "updated profile %q\n", pr.Name)
	if *ip != "" && pr.Host == "" {
		fmt.Fprintln(stdout, "warning: no domain is set, so the IP is the certificate identity — re-enroll after changing it")
	}
	return 0, nil
}

func cmdShell(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("shell", flag.ContinueOnError)
	fs.SetOutput(stdout)
	profile := fs.String("profile", "", "profile name")
	pin := pinFlag(fs)
	connect := connectFlag(fs)
	dialHost := dialHostFlag(fs)
	tlsProfile, ech, allowCleartext, dns := dialFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if err := applyDialPolicy(*tlsProfile, *ech, *allowCleartext); err != nil {
		return 1, err
	}
	if err := checkPin(*pin); err != nil {
		return 1, err
	}
	if err := checkConnect(*connect); err != nil {
		return 1, err
	}
	if err := checkDialHost(*dialHost); err != nil {
		return 1, err
	}
	cs, err := openSession(stdin, stdout, *profile, *connect, *pin, *dialHost, true, *ech, dns)
	if err != nil {
		return fail(err)
	}
	defer cs.close()
	code, err := client.Shell(ctx, cs.profile, cs.verifier, client.ShellHooks{
		Pinned: cs.pin,
		OnReconnect: func(attempt int) {
			fmt.Fprintln(stderr, "— reconnected, new shell —")
		},
	})
	if err != nil {
		return fail(err)
	}
	return code, nil
}

func cmdRun(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stdout)
	profile := fs.String("profile", "", "profile name")
	pin := pinFlag(fs)
	connect := connectFlag(fs)
	dialHost := dialHostFlag(fs)
	tlsProfile, ech, allowCleartext, dns := dialFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if err := applyDialPolicy(*tlsProfile, *ech, *allowCleartext); err != nil {
		return 1, err
	}
	if err := checkPin(*pin); err != nil {
		return 1, err
	}
	if err := checkConnect(*connect); err != nil {
		return 1, err
	}
	if err := checkDialHost(*dialHost); err != nil {
		return 1, err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return 1, errors.New("usage: vpsctl run --profile <p> [--protocol X] [--dial-host addr] -- cmd")
	}
	cs, err := openSession(stdin, stdout, *profile, *connect, *pin, *dialHost, true, *ech, dns)
	if err != nil {
		return fail(err)
	}
	defer cs.close()
	// Everything after -- joined: the server runs it via the remote shell
	//
	code, err := client.Run(ctx, client.RunOptions{
		Profile:  cs.profile,
		Verifier: cs.verifier,
		Cmd:      strings.Join(cmdArgs, " "),
		Stdout:   stdout,
		Pinned:   cs.pin,
		Notice:   noticePrinter(stderr),
	})
	if err != nil {
		return fail(err)
	}
	return code, nil
}

func cmdPut(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return cmdTransfer(ctx, args, stdin, stdout, stderr, true)
}

func cmdGet(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return cmdTransfer(ctx, args, stdin, stdout, stderr, false)
}

func cmdTransfer(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, isPut bool) (int, error) {
	name := "put"
	if !isPut {
		name = "get"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stdout)
	profile := fs.String("profile", "", "profile name")
	pin := pinFlag(fs)
	connect := connectFlag(fs)
	dialHost := dialHostFlag(fs)
	var zipFolder *bool
	var zipMode *string
	if isPut {
		zipFolder = fs.Bool("zip", false, "upload a folder as one archive, extracted on the server")
		zipMode = fs.String("zip-mode", "refuse", "with --zip: refuse|merge|replace an existing destination folder")
	}
	tlsProfile, ech, allowCleartext, dns := dialFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if err := applyDialPolicy(*tlsProfile, *ech, *allowCleartext); err != nil {
		return 1, err
	}
	if err := checkPin(*pin); err != nil {
		return 1, err
	}
	if err := checkConnect(*connect); err != nil {
		return 1, err
	}
	if err := checkDialHost(*dialHost); err != nil {
		return 1, err
	}
	mode := client.ConflictRefuse
	if zipMode != nil {
		switch *zipMode {
		case "refuse":
		case "merge":
			mode = client.ConflictMerge
		case "replace":
			mode = client.ConflictReplace
		default:
			return 1, fmt.Errorf("--zip-mode must be refuse, merge or replace")
		}
	}
	pos := fs.Args()
	if len(pos) == 0 || len(pos) > 2 {
		if isPut {
			return 1, fmt.Errorf("usage: vpsctl put --profile <p> [--protocol X] [--zip [--zip-mode refuse|merge|replace]] [--dial-host addr] <local> [remote]")
		}
		return 1, fmt.Errorf("usage: vpsctl get --profile <p> [--protocol X] [--dial-host addr] <remote> [local]")
	}
	// One-shot transfers skip the interactive dial prompt (pipes and e2e
	// stay prompt-free anyway).
	cs, err := openSession(stdin, stdout, *profile, *connect, *pin, *dialHost, false, *ech, dns)
	if err != nil {
		return fail(err)
	}
	defer cs.close()
	// Transfers honor the effective pin the way run/shell do: openSession
	// already marked an explicit --protocol as DialProto; with no flag the
	// profile's enroll-mandated Protocol applies via PinnedProto().
	if cs.pin != "" {
		cs.profile.DialProto = cs.pin
	}
	progress := func(done, total int64) {
		fmt.Fprintf(stderr, "\r%d/%d bytes", done, total)
	}
	remote, local := transferArgs(isPut, pos)
	opts := client.TransferOptions{Progress: progress, Notice: noticePrinter(stderr)}
	if isPut {
		if zipFolder != nil && *zipFolder {
			err = putFolder(ctx, cs, local, remote, mode, opts, stderr)
		} else {
			err = client.Put(ctx, cs.profile, cs.verifier, local, remote, opts)
		}
	} else {
		err = client.Get(ctx, cs.profile, cs.verifier, remote, local, opts)
	}
	if err != nil {
		fmt.Fprintln(stderr)
		return fail(err)
	}
	fmt.Fprintln(stderr, "\nsha256 ok")
	return 0, nil
}

// putFolder uploads a folder as one archive: zip locally, send once, let the
// server extract it (--zip). A conflicting destination is reported with the
// --zip-mode escape hatch rather than prompting — one-shot commands stay
// prompt-free.
func putFolder(ctx context.Context, cs *cmdSession, local, remote string,
	mode client.ConflictMode, opts client.TransferOptions, stderr io.Writer) error {
	arc, err := client.ZipFolder(ctx, local, client.ZipOptions{
		Progress: func(done, total int64) {
			fmt.Fprintf(stderr, "\rzipping %d/%d bytes", done, total)
		},
		Notice: func(line string) { fmt.Fprintln(stderr, line) },
	})
	if err != nil {
		return err
	}
	defer func() { _ = arc.Close() }()
	fmt.Fprintf(stderr, "\rzipped %d files into %d bytes, uploading…\n", arc.Files, arc.ZipBytes)
	err = client.PutArchive(ctx, cs.profile, cs.verifier, arc, remote,
		client.ArchiveOptions{TransferOptions: opts, Mode: mode})
	if errors.Is(err, client.ErrDestExists) {
		return fmt.Errorf("%w — pick another name, or retry with --zip-mode merge|replace", err)
	}
	return err
}

// transferArgs resolves the optional second positional argument: with one
// path the other side reuses the basename.
func transferArgs(isPut bool, pos []string) (remote, local string) {
	first := pos[0]
	if len(pos) == 2 {
		if isPut {
			return pos[1], first
		}
		return first, pos[1]
	}
	base := filepath.Base(first)
	if isPut {
		return base, first
	}
	return first, base
}

func cmdRenew(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	fs.SetOutput(stdout)
	profile := fs.String("profile", "", "profile name")
	tlsProfile, ech, allowCleartext, dns := dialFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if err := applyDialPolicy(*tlsProfile, *ech, *allowCleartext); err != nil {
		return 1, err
	}
	cs, err := openSession(stdin, stdout, *profile, "", "", "", false, *ech, dns)
	if err != nil {
		return fail(err)
	}
	defer cs.close()
	cert, err := client.RenewCert(ctx, cs.profile, cs.verifier)
	if err != nil {
		return fail(err)
	}
	for i := range cs.store.Data().Profiles {
		if cs.store.Data().Profiles[i].ID == cs.profile.ID {
			cs.store.Data().Profiles[i].DeviceCert = cert
		}
	}
	if err := cs.store.Save(); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "certificate renewed (serial unchanged — allowlist intact)")
	return 0, nil
}

func cmdExport(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	if len(args) != 1 {
		return 1, errors.New("usage: vpsctl export <file.vpx>")
	}
	// M-6: refuse anything that is not a regular local file path — an
	// existing directory, a device, or any non-regular target must never
	// receive a vault export (a stray `vpsctl export /dev/sda` would
	// otherwise happily write ciphertext into a block device).
	dest := args[0]
	if fi, serr := os.Lstat(dest); serr == nil { // Lstat: a symlink is not a regular file
		if !fi.Mode().IsRegular() {
			return fail(errors.New("refusing to export — target already exists and is not a regular file"))
		}
		// Existing regular file: confirm before overwrite.
		pre := client.NewPrompter(stdin, stdout)
		ok, cerr := pre.Confirm(fmt.Sprintf("%s exists — overwrite? [y/N] ", dest))
		if cerr != nil {
			return fail(cerr)
		}
		if !ok {
			fmt.Fprintln(stdout, "cancelled — nothing written")
			return 0, nil
		}
	} else if !os.IsNotExist(serr) {
		return fail(serr)
	}
	args[0] = dest
	p := client.NewPrompter(stdin, stdout)
	s, err := client.OpenVault(p)
	if err != nil {
		return fail(err)
	}
	defer s.Close()
	pw1, err := p.Secret("export passphrase: ")
	if err != nil {
		return fail(err)
	}
	pw2, err := p.Secret("confirm export passphrase: ")
	if err != nil {
		return fail(err)
	}
	if pw1 != pw2 {
		return fail(errors.New("passphrases do not match"))
	}
	blob, err := vault.Export(*s.Data(), pw1)
	if err != nil {
		return fail(err)
	}
	f, err := client.OpenPrivateFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fail(err)
	}
	if _, err := f.Write(blob); err != nil {
		_ = f.Close()
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "exported %s\n", args[0])
	return 0, nil
}

func cmdImport(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	if len(args) != 1 {
		return 1, errors.New("usage: vpsctl import <file.vpx>")
	}
	blob, err := os.ReadFile(args[0])
	if err != nil {
		return fail(err)
	}
	p := client.NewPrompter(stdin, stdout)
	pw, err := p.Secret("export passphrase: ")
	if err != nil {
		return fail(err)
	}
	imported, err := vault.Import(blob, pw)
	if err != nil {
		return fail(err)
	}
	path, err := client.VaultPath()
	if err != nil {
		return fail(err)
	}
	if _, statErr := os.Stat(path); statErr == nil {
		ok, err := p.Confirm("overwrite existing vault? [y/N] ")
		if err != nil {
			return fail(err)
		}
		if !ok {
			fmt.Fprintln(stdout, "cancelled")
			return 0, nil
		}
		s, err := client.OpenVault(p)
		if err != nil {
			return fail(err)
		}
		defer s.Close()
		*s.Data() = *imported
		if err := s.Save(); err != nil {
			return fail(err)
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fail(err)
		}
		vp1, err := p.Secret("vault password: ")
		if err != nil {
			return fail(err)
		}
		vp2, err := p.Secret("confirm vault password: ")
		if err != nil {
			return fail(err)
		}
		if vp1 != vp2 {
			return fail(errors.New("passphrases do not match"))
		}
		s, err := vault.Create(path, vp1)
		if err != nil {
			return fail(err)
		}
		defer s.Close()
		*s.Data() = *imported
		if err := s.Save(); err != nil {
			return fail(err)
		}
	}
	fmt.Fprintln(stdout, "vault imported")
	return 0, nil
}

// syncTimeout is the serve-side pairing window (: only the serving
// clock matters).
const syncTimeout = 5 * time.Minute

func cmdSync(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	if len(args) == 0 {
		return 1, errors.New("usage: vpsctl sync <serve|join>")
	}
	switch args[0] {
	case "serve":
		return cmdSyncServe(args[1:], stdin, stdout)
	case "join":
		return cmdSyncJoin(args[1:], stdin, stdout)
	default:
		return 1, fmt.Errorf("unknown sync subcommand %q — usage: vpsctl sync <serve|join>", args[0])
	}
}

func cmdSyncServe(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("sync serve", flag.ContinueOnError)
	fs.SetOutput(stdout)
	bind := fs.String("bind", "", "restrict the listener to one address (default: all interfaces)")
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	p := client.NewPrompter(stdin, stdout)
	s, err := client.OpenVault(p)
	if err != nil {
		return fail(err)
	}
	defer s.Close()
	code, err := client.GenCode()
	if err != nil {
		return fail(err)
	}
	l, err := net.Listen("tcp", net.JoinHostPort(*bind, "0"))
	if err != nil {
		return fail(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	for _, ip := range client.LanIPs() {
		fmt.Fprintf(stdout, "  %s\n", net.JoinHostPort(ip, strconv.Itoa(port)))
	}
	// the serve side must state exactly how sensitive the payload is and
	// confirm BEFORE the listener accepts anything. The vault carries private
	// keys (device TLS key, client Noise static) and the connection
	// passphrase — leaking one pairing code means full device impersonation,
	// silently and permanently. The e2e/CLI paths drive this prompt via
	// a "y" line appended to stdin (see e2e TestE2ESync).
	fmt.Fprintln(stdout, "this transfer includes every profile's private keys (device TLS key,")
	fmt.Fprintln(stdout, "client Noise static) and the connection passphrase")
	// The pairing code itself is revealed only after confirmation.
	ok, cerr := p.Confirm("serve the full vault to the pairing-code holder? [y/N] ")
	if cerr != nil {
		_ = l.Close()
		return fail(cerr)
	}
	if !ok {
		_ = l.Close()
		fmt.Fprintln(stdout, "cancelled — vault not served")
		return 0, nil
	}
	fmt.Fprintf(stdout, "\npairing code: %s\nexpires in %s, single use\n", client.FormatCode(code), syncTimeout)
	_, err = client.SyncServe(l, code, *s.Data(), syncTimeout)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "sync complete")
	return 0, nil
}

func cmdSyncJoin(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	if len(args) != 1 {
		return 1, errors.New("usage: vpsctl sync join <ip:port>")
	}
	p := client.NewPrompter(stdin, stdout)
	s, err := client.OpenVault(p)
	if err != nil {
		return fail(err)
	}
	defer s.Close()
	code, err := p.Line("pairing code: ")
	if err != nil {
		return fail(err)
	}
	remote, diff, err := client.SyncJoin(args[0], strings.TrimSpace(code), s.Data())
	if err != nil {
		return fail(err)
	}
	if len(diff.Details) == 0 {
		fmt.Fprintln(stdout, "remote vault has nothing new")
		return 0, nil
	}
	fmt.Fprintln(stdout, "incoming changes:")
	for _, d := range diff.Details {
		fmt.Fprintf(stdout, "  %s\n", d)
	}
	ok, err := p.Confirm("merge into this vault? [y/N] ")
	if err != nil {
		return fail(err)
	}
	if !ok {
		fmt.Fprintln(stdout, "cancelled — vault unchanged")
		return 0, nil
	}
	*s.Data() = client.Merge(*s.Data(), remote, time.Now())
	if err := s.Save(); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "vault synced")
	return 0, nil
}

// cmdPasswd re-keys the local vault: unlock with the current password,
// then set a new one (confirmed twice).
func cmdPasswd(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	if len(args) != 0 {
		return 1, errors.New("usage: vpsctl passwd")
	}
	p := client.NewPrompter(stdin, stdout)
	s, err := client.OpenVault(p)
	if err != nil {
		return fail(err)
	}
	defer s.Close()
	pw1, err := p.Secret("new vault password: ")
	if err != nil {
		return fail(err)
	}
	pw2, err := p.Secret("confirm new vault password: ")
	if err != nil {
		return fail(err)
	}
	if pw1 != pw2 {
		return fail(errors.New("passphrases do not match"))
	}
	if err := s.ChangePassword(pw1); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "vault password changed")
	return 0, nil
}

// cmdPurge deletes the local vault — every profile and device private
// key — after an explicit confirmation.
func cmdPurge(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("purge", flag.ContinueOnError)
	fs.SetOutput(stdout)
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	path, err := client.VaultPath()
	if err != nil {
		return fail(err)
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(stdout, "no vault at %s — nothing to purge\n", path)
			return 0, nil
		}
		return fail(err)
	}
	p := client.NewPrompter(stdin, stdout)
	fmt.Fprintf(stdout, "this deletes %s — every profile and device private key in it\n", path)
	ok, err := p.Confirm("purge the vault? [y/N] ")
	if err != nil {
		return fail(err)
	}
	if !ok {
		fmt.Fprintln(stdout, "cancelled — vault kept")
		return 0, nil
	}
	// Remove the vault and its lock file, then the directory only if purge
	// emptied it: the config directory can hold unrelated files, and
	// RemoveAll on the parent would delete those too — with no undo.
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fail(err)
	}
	if err := os.Remove(path + ".lock"); err != nil && !os.IsNotExist(err) {
		return fail(err)
	}
	dir := filepath.Dir(path)
	if entries, rerr := os.ReadDir(dir); rerr == nil && len(entries) == 0 {
		if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
			return fail(err)
		}
	}
	fmt.Fprintf(stdout, "removed %s\n", path)
	return 0, nil
}
