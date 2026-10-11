// Command vpsctld is the VPS emergency-access daemon CLI (spec §5.1).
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
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"vpscontroller/internal/config"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/server"
)

const version = "0.1.0"

// Swappable for tests: where the unit lands and how systemctl is invoked.
var (
	unitPath  = "/etc/systemd/system/vpsctld.service"
	systemctl = func(args ...string) error {
		return exec.Command("systemctl", args...).Run()
	}
)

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
		return cmdEnrollFile(args[1:], stdout)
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
	reverseProxy := fs.Bool("reverse-proxy", false, "the domain is reachable through nginx or another reverse proxy on --port")
	port := fs.Int("port", 443, "advertised port clients dial (and what the reverse proxy listens on)")
	bind := fs.String("bind", "0.0.0.0", "TCP mux bind address")
	listenPort := fs.Int("listen-port", 0, "TCP mux bind port (0 = same as --port)")
	udpPort := fs.Int("udp-port", 0, "UDP bind+advertise port (0 = same as --port)")
	proto := fs.String("protocol", "tcp", "enrollment file's starting client preference (all five listen regardless)")
	gen := fs.Bool("gen-passphrase", false, "generate a 24-char passphrase and print it once")
	out := fs.String("out", "", "enrollment file path (default <data-dir>/client.enroll)")
	force := fs.Bool("force", false, "overwrite an existing install")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *interactive || *iShort {
		s, err := wizardInit(stdin, stdout, initSettings{
			dataDir: *dataDir, host: *host, ip: *ip, reverseProxy: *reverseProxy,
			port: *port, bind: *bind, listenPort: *listenPort, udpPort: *udpPort,
			protocol: *proto, genPass: *gen, out: *out, force: *force,
		})
		if err != nil {
			return err
		}
		dataDir, host, ip, reverseProxy = &s.dataDir, &s.host, &s.ip, &s.reverseProxy
		port, bind, listenPort, udpPort = &s.port, &s.bind, &s.listenPort, &s.udpPort
		proto, gen, out, force = &s.protocol, &s.genPass, &s.out, &s.force
	}
	if *host == "" && *ip == "" {
		return errors.New("init requires a domain (--host) or a public IP (--ip)")
	}
	switch *proto {
	case "tcp", "ws", "grpc", "http", "udp":
	default:
		return fmt.Errorf("unsupported protocol: %s", *proto)
	}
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
		DataDir:         *dataDir,
		Host:            *host,
		IP:              *ip,
		ReverseProxy:    *reverseProxy,
		Bind:            *bind,
		DefaultProtocol: *proto,
		Port:            *port,
		ListenPort:      *listenPort,
		UDPPort:         *udpPort,
		Passphrase:      passphrase,
		GenPassphrase:   *gen,
		EnrollOut:       *out,
		Force:           *force,
		Out:             stdout,
	})
}

func cmdEnrollFile(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("enroll-file", flag.ContinueOnError)
	fs.SetOutput(stdout)
	dataDir := fs.String("data-dir", "/etc/vpsctld", "data directory")
	out := fs.String("out", "", "output path (default <data-dir>/client.enroll)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*dataDir)
	if err != nil {
		return err
	}
	noisePriv, err := os.ReadFile(filepath.Join(*dataDir, "keys", "noise.key"))
	if err != nil {
		return err
	}
	key, err := ecdh.X25519().NewPrivateKey(noisePriv)
	if err != nil {
		return errors.New("noise key corrupt — re-run vpsctld init --force")
	}
	caPEM, err := os.ReadFile(filepath.Join(*dataDir, "keys", "ca.crt"))
	if err != nil {
		return err
	}
	dest := *out
	if dest == "" {
		dest = filepath.Join(*dataDir, "client.enroll")
	}
	if err := pki.WriteEnrollFile(dest, pki.EnrollFile{
		Version:        1,
		Host:           cfg.Host,
		IP:             cfg.IP,
		ReverseProxy:   cfg.ReverseProxy,
		Port:           cfg.Port,
		UDPPort:        cfg.UDPPort,
		Protocol:       cfg.DefaultProtocol,
		ServerNoisePub: key.PublicKey().Bytes(),
		ServerVerifyCA: caPEM,
		Salt:           cfg.Salt,
	}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s (public — verify its fingerprints during vpsctl setup, H3)\n", dest)
	return nil
}

func cmdInstall(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stdout)
	// No flags: all five protocols always start with the daemon (spec §5.4).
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
	// Load runs the permission guard first (spec §7): a 0644 verifier never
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
	if _, err := core.ListenMux(ctx, *dataDir, cfg.Bind, cfg.ListenPort); err != nil {
		return err
	}
	// UDP always binds all-interfaces (spec §5.5): the firewall decides.
	if _, err := core.ListenUDP(ctx, net.JoinHostPort("0.0.0.0", strconv.Itoa(cfg.UDPPort))); err != nil {
		return err
	}
	log.Printf("listening tcp-mux on %s:%d (tcp/ws/grpc/http), udp on 0.0.0.0:%d",
		cfg.Bind, cfg.ListenPort, cfg.UDPPort)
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
	if err := config.Modify(*dataDir, func(s *config.Server) error { return s.Revoke(*name) }); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked %s (effective at the device's next connection)\n", *name)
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
