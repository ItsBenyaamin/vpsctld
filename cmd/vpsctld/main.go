// Command vpsctld is the VPS emergency-access daemon CLI.
package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"vpscontroller/internal/config"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/server"
)

const version = "0.1.0"

// Swappable for tests: where the unit lands and how systemctl/pgrep/kill
// are invoked.
var (
	unitPath  = "/etc/systemd/system/vpsctld.service"
	systemctl = func(args ...string) error {
		return exec.Command("systemctl", args...).Run()
	}
	pgrep = func(pattern string) ([]byte, error) {
		return exec.Command("pgrep", "-x", pattern).Output()
	}
	killPID = func(pid int) error {
		return syscall.Kill(pid, syscall.SIGTERM)
	}
	executable = os.Executable
	// killForeground is the whole "stop hand-started vpsctld" step, swapped
	// in tests.
	killForeground = stopForegroundVpsctld
)

// stopForegroundVpsctld SIGTERMs hand-started `vpsctld server` processes.
// It deliberately does NOT use `pkill -x vpsctld`: this very command is named
// vpsctld, so pkill would SIGTERM the purge/uninstall/stop process before it
// removes the unit or the data directory (observed as exit 143 with the data
// dir left behind).
func stopForegroundVpsctld(stdout io.Writer) {
	out, err := pgrep("vpsctld")
	if err != nil {
		fmt.Fprintln(stdout, "no foreground vpsctld server process")
		return
	}
	pids := serverPIDs(out, os.Getpid())
	if len(pids) == 0 {
		fmt.Fprintln(stdout, "no foreground vpsctld server process")
		return
	}
	for _, pid := range pids {
		if err := killPID(pid); err != nil {
			fmt.Fprintf(stdout, "could not stop foreground vpsctld (pid %d): %v\n", pid, err)
		}
	}
	fmt.Fprintln(stdout, "killed foreground vpsctld server process")
}

// serverPIDs parses pgrep output and drops self, so a teardown command never
// kills the process doing the teardown.
func serverPIDs(out []byte, self int) []int {
	var pids []int
	for _, field := range strings.Fields(string(out)) {
		pid, err := strconv.Atoi(field)
		if err == nil && pid > 0 && pid != self {
			pids = append(pids, pid)
		}
	}
	return pids
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) > 0 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h") {
		printUsage(stdout)
		return nil
	}
	if len(args) == 0 {
		printUsage(stdout)
		return errors.New("no command given")
	}
	switch args[0] {
	case "init":
		return cmdInit(args[1:], stdin, stdout)
	case "enroll-file":
		return cmdEnrollFile(args[1:], stdin, stdout)
	case "config":
		return cmdConfig(args[1:], stdin, stdout)
	case "install":
		return cmdInstall(args[1:], stdout)
	case "server":
		return cmdServer(args[1:], stdout)
	case "renew":
		return cmdRenew(args[1:], stdout)
	case "revoke":
		return cmdRevoke(args[1:], stdout)
	case "enrollment":
		return cmdEnrollment(args[1:], stdout)
	case "stop":
		return cmdStop(args[1:], stdout)
	case "purge":
		return cmdPurge(args[1:], stdin, stdout)
	case "uninstall":
		return cmdUninstall(args[1:], stdin, stdout)
	case "version":
		fmt.Fprintf(stdout, "vpsctld %s\n", version)
		return nil
	default:
		return fmt.Errorf("unknown command %q — run `vpsctld help` for the full reference", args[0])
	}
}

func cmdInit(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stdout)
	interactive := fs.Bool("interactive", false, "step through every setting with prompts (alias -i)")
	iShort := fs.Bool("i", false, "alias for --interactive")
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	host := fs.String("host", "", "advertised domain (DNS name clients verify the cert against)")
	ip := fs.String("ip", "", "public IP clients dial directly, without a reverse proxy")
	reverseProxy := fs.Bool("reverse-proxy", false, "the domain is fronted by nginx or another reverse proxy on 443 (it dials 443, the app port is for the IP)")
	port := fs.Int("port", 443, "app port: what the daemon binds, and what clients dial on the IP")
	bind := fs.String("bind", "0.0.0.0", "TCP mux bind address")
	proto := fs.String("protocol", "", "single transport the server listens on and enrolled clients must use (empty or all = all five listen, clients auto-ladder; a per-invocation client --protocol overrides)")
	wsPath := fs.String("ws-path", "/ws", "WebSocket upgrade path (clients and any proxy must match)")
	maxSessions := fs.Int("max-sessions", config.DefaultMaxSessions, "concurrent authenticated sessions server-wide")
	maxConns := fs.Int("max-connections", config.DefaultMaxConnections, "concurrent pre-auth connections server-wide")
	maxConnsPerIP := fs.Int("max-connections-per-ip", config.DefaultMaxConnectionsPerIP, "concurrent pre-auth connections per non-loopback IP")
	maxHandshakes := fs.Int("max-handshakes", config.DefaultMaxHandshakes, "concurrent connections inside handshake/classification")
	hardened := fs.Bool("hardened", false, "enable hardened AEAD framing (hf1) for clients that support it")
	gen := fs.Bool("gen-passphrase", false, "generate a 24-char passphrase and print it once")
	out := fs.String("out", "", "enrollment file path (default <data-dir>/client.enroll)")
	force := fs.Bool("force", false, "overwrite an existing install")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *interactive || *iShort {
		s, err := wizardInit(stdin, stdout, initSettings{
			dataDir: *dataDir, host: *host, ip: *ip, reverseProxy: *reverseProxy,
			port: *port, bind: *bind, wsPath: *wsPath,
			maxSessions: *maxSessions, maxConns: *maxConns,
			maxConnsPerIP: *maxConnsPerIP, maxHandshakes: *maxHandshakes,
			protocol: *proto, genPass: *gen, out: *out, force: *force,
		})
		if err != nil {
			return err
		}
		dataDir, host, ip, reverseProxy = &s.dataDir, &s.host, &s.ip, &s.reverseProxy
		port, bind = &s.port, &s.bind
		maxSessions, maxConns = &s.maxSessions, &s.maxConns
		maxConnsPerIP, maxHandshakes = &s.maxConnsPerIP, &s.maxHandshakes
		proto, wsPath, gen, out, force = &s.protocol, &s.wsPath, &s.genPass, &s.out, &s.force
	}
	for _, l := range []struct {
		name string
		v    int
	}{
		{"max-sessions", *maxSessions},
		{"max-connections", *maxConns},
		{"max-connections-per-ip", *maxConnsPerIP},
		{"max-handshakes", *maxHandshakes},
	} {
		if l.v < 1 {
			return fmt.Errorf("--%s must be positive", l.name)
		}
	}
	if *host == "" && *ip == "" {
		return errors.New("init requires a domain (--host) or a public IP (--ip)")
	}
	normalized, err := config.NormalizeDefaultProtocol(*proto)
	if err != nil {
		return fmt.Errorf("unsupported protocol: %w", err)
	}
	*proto = normalized
	passphrase := ""
	if !*gen {
		br := bufio.NewReader(stdin)
		p1, err := askSecret(br, stdin, stdout, "connection passphrase:")
		if err != nil {
			return err
		}
		p2, err := askSecret(br, stdin, stdout, "confirm passphrase:")
		if err != nil {
			return err
		}
		if p1 != p2 {
			return errors.New("passphrases do not match")
		}
		if err := pki.VerifyPassphrasePolicy(p1); err != nil {
			return err
		}
		passphrase = p1
	}
	return pki.Init(pki.InitOptions{
		DataDir:             *dataDir,
		Host:                *host,
		IP:                  *ip,
		ReverseProxy:        *reverseProxy,
		Bind:                *bind,
		DefaultProtocol:     *proto,
		WSPath:              *wsPath,
		Port:                *port,
		MaxSessions:         *maxSessions,
		MaxConnections:      *maxConns,
		MaxConnectionsPerIP: *maxConnsPerIP,
		MaxHandshakes:       *maxHandshakes,
		Hardened:            *hardened,
		Passphrase:          passphrase,
		GenPassphrase:       *gen,
		EnrollOut:           *out,
		Force:               *force,
		Out:                 stdout,
	})
}

func cmdEnrollFile(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("enroll-file", flag.ContinueOnError)
	fs.SetOutput(stdout)
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	out := fs.String("out", "", "output path (default <data-dir>/client.enroll)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dest, err := writeEnrollFile(*dataDir, *out, stdin, stdout)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s (encrypted with the connection passphrase — hand it to clients with the passphrase, and verify its fingerprints during vpsctl setup, H3)\n", dest)
	return nil
}

// cmdConfig edits the server config in place. The daemon reads it at
// startup, so the caller must restart it. A WebSocket path or listen-protocol
// change is also reflected in the public enrollment file, which clients must
// redistribute.
func cmdConfig(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	fs.SetOutput(stdout)
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	wsPath := fs.String("ws-path", "", "WebSocket upgrade path")
	proto := fs.String("protocol", "", "single transport the server listens on (all = all five, clearing any pin)")
	maxSessions := fs.Int("max-sessions", 0, "concurrent authenticated sessions server-wide")
	maxConns := fs.Int("max-connections", 0, "concurrent pre-auth connections server-wide")
	maxConnsPerIP := fs.Int("max-connections-per-ip", 0, "concurrent pre-auth connections per non-loopback IP")
	maxHandshakes := fs.Int("max-handshakes", 0, "concurrent connections inside handshake/classification")
	hardened := fs.Bool("hardened", false, "enable hardened AEAD framing (hf1) for clients that support it")
	legacy := fs.Bool("no-hardened", false, "disable hardened AEAD framing (hf1)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// --protocol "" is a valid value (all five), so presence — not the
	// value alone — decides whether it was given.
	protoSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "protocol" {
			protoSet = true
		}
	})
	var normalizedProto string
	if protoSet {
		n, err := config.NormalizeDefaultProtocol(*proto)
		if err != nil {
			return fmt.Errorf("--protocol: %w", err)
		}
		normalizedProto = n
	}
	if *hardened && *legacy {
		return errors.New("--hardened and --no-hardened are mutually exclusive")
	}
	for _, l := range []struct {
		name string
		v    int
	}{
		{"max-sessions", *maxSessions},
		{"max-connections", *maxConns},
		{"max-connections-per-ip", *maxConnsPerIP},
		{"max-handshakes", *maxHandshakes},
	} {
		if l.v < 0 {
			return fmt.Errorf("--%s must be positive", l.name)
		}
	}
	anyLimit := *maxSessions != 0 || *maxConns != 0 || *maxConnsPerIP != 0 || *maxHandshakes != 0
	if *wsPath == "" && !protoSet && !anyLimit && !*hardened && !*legacy {
		return errors.New("config requires at least one setting (--ws-path, --protocol, --max-sessions, --max-connections, --max-connections-per-ip, --max-handshakes, --hardened/--no-hardened)")
	}
	if *wsPath != "" {
		if err := config.ValidateWSPath(*wsPath); err != nil {
			return fmt.Errorf("--ws-path: %w", err)
		}
	}
	cfg, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	if *wsPath != "" {
		cfg.WSPath = *wsPath
	}
	if protoSet {
		cfg.DefaultProtocol = normalizedProto // "" (from ""/all) = all five
	}
	if *maxSessions != 0 {
		cfg.MaxSessions = *maxSessions
	}
	if *maxConns != 0 {
		cfg.MaxConnections = *maxConns
	}
	if *maxConnsPerIP != 0 {
		cfg.MaxConnectionsPerIP = *maxConnsPerIP
	}
	if *maxHandshakes != 0 {
		cfg.MaxHandshakes = *maxHandshakes
	}
	if *hardened {
		cfg.Hardened = true
	}
	if *legacy {
		cfg.Hardened = false
	}
	if err := cfg.Save(*dataDir); err != nil {
		return err
	}
	if *wsPath != "" || protoSet {
		dest, err := writeEnrollFile(*dataDir, "", stdin, stdout)
		if err != nil {
			return err
		}
		if *wsPath != "" {
			fmt.Fprintf(stdout, "ws path set to %s\n", *wsPath)
		}
		if protoSet {
			if normalizedProto == "" {
				fmt.Fprintln(stdout, "protocol set to all (server listens on all five transports)")
			} else {
				fmt.Fprintf(stdout, "protocol set to %s (server listens only on %s)\n", normalizedProto, normalizedProto)
			}
		}
		fmt.Fprintf(stdout, "restart vpsctld to apply it, then redistribute %s (clients and any proxy must match)\n", dest)
	} else if *hardened || *legacy {
		if *hardened {
			fmt.Fprintln(stdout, "hardened framing enabled; restart vpsctld to apply it (clients that support hf1 pick it up automatically)")
		} else {
			fmt.Fprintln(stdout, "hardened framing disabled; restart vpsctld to apply it")
		}
	} else {
		fmt.Fprintln(stdout, "limits updated; restart vpsctld to apply them")
	}
	return nil
}

// writeEnrollFile regenerates the encrypted enrollment file from config and
// the local keys and returns its path. The server stores only the verifier,
// never the passphrase, so the operator supplies it here to re-encrypt.
func writeEnrollFile(dataDir, out string, stdin io.Reader, stdout io.Writer) (string, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return "", err
	}
	noisePriv, err := os.ReadFile(filepath.Join(dataDir, "keys", "noise.key"))
	if err != nil {
		return "", err
	}
	key, err := ecdh.X25519().NewPrivateKey(noisePriv)
	if err != nil {
		return "", errors.New("noise key corrupt — re-run vpsctld init --force")
	}
	caPEM, err := os.ReadFile(filepath.Join(dataDir, "keys", "ca.crt"))
	if err != nil {
		return "", err
	}
	dest := out
	if dest == "" {
		dest = filepath.Join(dataDir, "client.enroll")
	}
	br := bufio.NewReader(stdin)
	passphrase, err := askSecret(br, stdin, stdout, "connection passphrase (to encrypt client.enroll):")
	if err != nil {
		return "", err
	}
	if err := pki.WriteEnrollFile(dest, pki.EnrollFile{
		Version:        1,
		Host:           cfg.Host,
		IP:             cfg.IP,
		ReverseProxy:   cfg.ReverseProxy,
		WSPath:         cfg.WSPath,
		Port:           cfg.Port,
		Protocol:       cfg.DefaultProtocol,
		ServerNoisePub: key.PublicKey().Bytes(),
		ServerVerifyCA: caPEM,
		Salt:           cfg.Salt,
	}, passphrase); err != nil {
		return "", err
	}
	return dest, nil
}

func cmdInstall(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stdout)
	// No flags: the daemon listens per config (all five unless a single
	// protocol was pinned at init/config time).
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := config.WriteUnit(unitPath); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if err := systemctl("enable", "--now", "vpsctld"); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "installed %s\n", unitPath)
	return nil
}

func cmdServer(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(stdout)
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Load runs the permission guard first: a 0644 verifier never
	// reaches a listener.
	cfg, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	verifier, err := config.LoadVerifier(*dataDir)
	if err != nil {
		return err
	}
	core := server.NewCore(cfg, verifier, *dataDir)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if _, err := core.ListenMux(ctx, *dataDir, cfg.Bind, cfg.Port); err != nil {
		return err
	}
	listenSet := "tcp/ws/grpc/wsn/http"
	if cfg.DefaultProtocol != "" && cfg.DefaultProtocol != "all" {
		listenSet = cfg.DefaultProtocol + " only"
	}
	log.Printf("listening tcp-mux on %s:%d (%s)", cfg.Bind, cfg.Port, listenSet)
	<-ctx.Done()
	return nil
}

func cmdRenew(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	fs.SetOutput(stdout)
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	host := fs.String("host", "", "change the advertised domain, then re-sign the server cert")
	ip := fs.String("ip", "", "change the advertised public IP, then re-sign the server cert")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := pki.Renew(*dataDir, *host, *ip); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "server certificate renewed (client certs: vpsctl renew)")
	if *host != "" || *ip != "" {
		fmt.Fprintln(stdout, "address changed — re-run `vpsctld enroll-file` and hand the new file to clients")
	}
	return nil
}

func cmdRevoke(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	fs.SetOutput(stdout)
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	name := fs.String("name", "", "device name to remove")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("revoke requires --name <device>")
	}
	if err := config.Modify(*dataDir, func(s *config.Server) error {
		if err := s.Revoke(*name); err != nil {
			return err
		}
		s.EnrollmentClosed = true
		return nil
	}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked %s; enrollment closed (effective at the device's next connection)\n", *name)
	return nil
}

func cmdEnrollment(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("enrollment", flag.ContinueOnError)
	fs.SetOutput(stdout)
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	// flags may follow the positional word ("enrollment closed --data-dir …"),
	// which flag.Parse would stop at — extract the positional first.
	var stateArg string
	var flagArgs []string
	for _, a := range args {
		if a == "open" || a == "closed" {
			if stateArg != "" {
				return errors.New("usage: vpsctld enrollment [open|closed]")
			}
			stateArg = a
			continue
		}
		flagArgs = append(flagArgs, a)
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("usage: vpsctld enrollment [open|closed]")
	}
	switch stateArg {
	case "":
		s, err := config.Load(*dataDir)
		if err != nil {
			return err
		}
		state := "open"
		if s.EnrollmentClosed {
			state = "closed"
		}
		fmt.Fprintf(stdout, "enrollment %s\n", state)
		return nil
	case "open", "closed":
		closed := stateArg == "closed"
		if err := config.Modify(*dataDir, func(s *config.Server) error {
			s.EnrollmentClosed = closed
			return nil
		}); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "enrollment %s\n", stateArg)
		return nil
	default:
		return errors.New("usage: vpsctld enrollment [open|closed]")
	}
}

func cmdStop(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	fs.SetOutput(stdout)
	if err := fs.Parse(args); err != nil {
		return err
	}
	stopDaemon(stdout)
	return nil
}

// stopDaemon stops the daemon every way it can be running: the systemd unit
// (disable --now is the inverse of install) and any hand-started foreground
// `vpsctld server` process. Both steps are best-effort — stop means "not
// running after", not "every step succeeded".
func stopDaemon(stdout io.Writer) {
	if err := systemctl("disable", "--now", "vpsctld"); err != nil {
		fmt.Fprintln(stdout, "systemd unit not disabled (not installed?)")
	} else {
		fmt.Fprintln(stdout, "stopped and disabled vpsctld.service")
	}
	// -x matches the process NAME exactly (audit L-3): a `-f` full-command
	// pattern would kill as root any unrelated process whose command line
	// merely contains the words "vpsctld server" (an editor, grep, tail).
	// The helper excludes this process — pkill -x vpsctld would match the
	// command doing the teardown.
	killForeground(stdout)
}

// removeUnit drops the systemd unit (if present) and reloads the manager.
func removeUnit(stdout io.Writer) error {
	if err := os.Remove(unitPath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	fmt.Fprintf(stdout, "removed %s\n", unitPath)
	return systemctl("daemon-reload")
}

// checkRemovableDataDir refuses a --data-dir that does not look like a
// vpsctld data directory, before the daemon is stopped or anything is
// deleted. Both purge and uninstall run as root and RemoveAll is absolute:
// a typo (or an empty flag value) would otherwise delete an unrelated tree —
// "/", $HOME, /etc — irrecoverably.
func checkRemovableDataDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("refusing to delete: empty --data-dir")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if abs == string(filepath.Separator) || abs == filepath.Dir(abs) {
		return fmt.Errorf("refusing to delete %q: not a data directory", abs)
	}
	if home, herr := os.UserHomeDir(); herr == nil && home != "" {
		if h, aerr := filepath.Abs(home); aerr == nil && abs == h {
			return fmt.Errorf("refusing to delete %q: that is the home directory", abs)
		}
	}
	// `init` writes config.json into the data directory; without it this is
	// somebody else's tree.
	if _, serr := os.Stat(filepath.Join(abs, "config.json")); serr != nil {
		return fmt.Errorf("refusing to delete %s: no config.json — not a vpsctld data directory", abs)
	}
	return nil
}

func cmdPurge(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("purge", flag.ContinueOnError)
	fs.SetOutput(stdout)
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkRemovableDataDir(*dataDir); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "this stops the daemon and deletes the unit (%s)\n", unitPath)
	fmt.Fprintf(stdout, "and every server secret in %s (CA, keys, config, client.enroll)\n", *dataDir)
	fmt.Fprintf(stdout, "the vpsctld binary stays — use `vpsctld uninstall` to remove it too\n")
	ok, err := askBool(bufio.NewReader(stdin), stdout, "purge?", false)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(stdout, "cancelled — nothing removed")
		return nil
	}
	stopDaemon(stdout)
	if err := removeUnit(stdout); err != nil {
		return err
	}
	if err := os.RemoveAll(*dataDir); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "removed %s\n", *dataDir)
	return nil
}

func cmdUninstall(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stdout)
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkRemovableDataDir(*dataDir); err != nil {
		return err
	}
	exe, err := executable()
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "this stops the daemon and deletes the unit (%s)\n", unitPath)
	fmt.Fprintf(stdout, "every server secret in %s, and the binary itself (%s)\n", *dataDir, exe)
	ok, err := askBool(bufio.NewReader(stdin), stdout, "uninstall?", false)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(stdout, "cancelled — nothing removed")
		return nil
	}
	stopDaemon(stdout)
	if err := removeUnit(stdout); err != nil {
		return err
	}
	if err := os.RemoveAll(*dataDir); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "removed %s\n", *dataDir)
	if err := os.Remove(exe); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "removed %s\n", exe)
	return nil
}
