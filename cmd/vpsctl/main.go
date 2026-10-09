// Command vpsctl is the emergency-access client (headless CLI; the TUI
// launches with no arguments, spec §6.2).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/client"
	"vpscontroller/internal/vault"
)

const version = "0.1.0"

func main() {
	code, err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(code)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 {
		// TUI (Task 20) — no arguments launches the full-screen app.
		return 1, errors.New("TUI not built yet — use vpsctl shell/run/put/get (see vpsctl version)")
	}
	switch args[0] {
	case "setup":
		return cmdSetup(args[1:], stdin, stdout)
	case "shell":
		return cmdShell(args[1:], stdin, stdout, stderr)
	case "run":
		return cmdRun(args[1:], stdin, stdout, stderr)
	case "put":
		return cmdPutGet(args[1:], stdin, stdout, stderr, true)
	case "get":
		return cmdPutGet(args[1:], stdin, stdout, stderr, false)
	case "renew":
		return cmdRenew(args[1:], stdin, stdout)
	case "export":
		return cmdExport(args[1:], stdin, stdout)
	case "import":
		return cmdImport(args[1:], stdin, stdout)
	case "sync":
		return cmdSync(args[1:], stdin, stdout)
	case "version":
		fmt.Fprintf(stdout, "vpsctl %s\n", version)
		return 0, nil
	default:
		return 1, fmt.Errorf("unknown command %q — usage: vpsctl <setup|shell|run|put|get|renew|export|import|sync|version>", args[0])
	}
}

// fail maps an error onto the spec §7 exit class and returns it.
func fail(err error) (int, error) { return client.ExitCode(err), err }

// unlock prompts for the vault password and resolves the requested profile
// plus its cached verifier (Argon2id once per CLI invocation — spec §6.2).
func unlock(p *client.Prompter, profileName string) (*vault.Store, vault.Profile, []byte, error) {
	s, err := client.OpenVault(p)
	if err != nil {
		return nil, vault.Profile{}, nil, err
	}
	prof, _, err := client.FindProfile(s.Data(), profileName)
	if err != nil {
		s.Close()
		return nil, vault.Profile{}, nil, err
	}
	return s, prof, authKDF(prof), nil
}

func authKDF(prof vault.Profile) []byte {
	return auth.KDF(string(prof.Passphrase), prof.Salt)
}

// pinFlag adds the --protocol pin (spec §6.2: disables auto-failover).
func pinFlag(fs *flag.FlagSet) *string {
	return fs.String("protocol", "", "pin one protocol {tcp,ws,grpc,http,udp} — disables auto-failover")
}

func checkPin(pin string) error {
	switch pin {
	case "", "tcp", "ws", "grpc", "http", "udp":
		return nil
	default:
		return fmt.Errorf("unsupported protocol: %s", pin)
	}
}

func noticePrinter(stderr io.Writer) func(proto string, cause error, next string) {
	return func(proto string, cause error, next string) {
		fmt.Fprintln(stderr, client.NoticeMessage(proto, cause, next))
	}
}

func cmdSetup(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stdout)
	enroll := fs.String("enroll", "", "path to client.enroll")
	fp := fs.String("fingerprint", "", "expected CA/Noise fingerprint (skips the confirm prompt)")
	add := fs.Bool("add", false, "enroll this machine as another device")
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if err := client.Setup(client.SetupOpts{
		EnrollPath: *enroll, Fingerprint: *fp, Add: *add, Stdin: stdin, Stdout: stdout,
	}); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "device enrolled")
	return 0, nil
}

func cmdShell(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("shell", flag.ContinueOnError)
	fs.SetOutput(stdout)
	profile := fs.String("profile", "", "profile name")
	pin := pinFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if err := checkPin(*pin); err != nil {
		return 1, err
	}
	p := client.NewPrompter(stdin, stdout)
	s, prof, verifier, err := unlock(p, *profile)
	if err != nil {
		return fail(err)
	}
	defer s.Close()
	code, err := client.Shell(context.Background(), prof, verifier, func(attempt int) {
		fmt.Fprintln(stderr, "— reconnected, new shell —")
	})
	if err != nil {
		return fail(err)
	}
	return code, nil
}

func cmdRun(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stdout)
	profile := fs.String("profile", "", "profile name")
	pin := pinFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if err := checkPin(*pin); err != nil {
		return 1, err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return 1, errors.New("usage: vpsctl run --profile <p> [--protocol X] -- cmd")
	}
	p := client.NewPrompter(stdin, stdout)
	s, prof, verifier, err := unlock(p, *profile)
	if err != nil {
		return fail(err)
	}
	defer s.Close()
	// Everything after -- joined: the server runs it via the remote shell
	// (spec §6.2).
	code, err := client.Run(context.Background(), prof, verifier, join(cmdArgs), stdout, *pin, noticePrinter(stderr))
	if err != nil {
		return fail(err)
	}
	return code, nil
}

func join(args []string) string {
	out := ""
	for i, a := range args {
		if i > 0 {
			out += " "
		}
		out += a
	}
	return out
}

func cmdPutGet(args []string, stdin io.Reader, stdout, stderr io.Writer, isPut bool) (int, error) {
	name := "put"
	if !isPut {
		name = "get"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stdout)
	profile := fs.String("profile", "", "profile name")
	pin := pinFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if err := checkPin(*pin); err != nil {
		return 1, err
	}
	pos := fs.Args()
	if len(pos) == 0 || len(pos) > 2 {
		return 1, fmt.Errorf("usage: vpsctl %s --profile <p> [--protocol X] <local> [remote] | <remote> [local]", name)
	}
	p := client.NewPrompter(stdin, stdout)
	s, prof, verifier, err := unlock(p, *profile)
	if err != nil {
		return fail(err)
	}
	defer s.Close()
	progress := func(done, total int64) {
		fmt.Fprintf(stderr, "\r%d/%d bytes", done, total)
	}
	ctx := context.Background()
	if isPut {
		local, remote := pos[0], ""
		if len(pos) == 2 {
			remote = pos[1]
		} else {
			remote = filepath.Base(pos[0])
		}
		err = client.Put(ctx, prof, verifier, local, remote, progress)
	} else {
		remote, local := pos[0], ""
		if len(pos) == 2 {
			local = pos[1]
		} else {
			local = filepath.Base(remote)
		}
		err = client.Get(ctx, prof, verifier, remote, local, progress)
	}
	if err != nil {
		fmt.Fprintln(stderr)
		return fail(err)
	}
	fmt.Fprintln(stderr, "\nsha256 ok")
	return 0, nil
}

func cmdRenew(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	fs.SetOutput(stdout)
	profile := fs.String("profile", "", "profile name")
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	p := client.NewPrompter(stdin, stdout)
	s, prof, verifier, err := unlock(p, *profile)
	if err != nil {
		return fail(err)
	}
	defer s.Close()
	cert, err := client.RenewCert(context.Background(), prof, verifier)
	if err != nil {
		return fail(err)
	}
	for i := range s.Data().Profiles {
		if s.Data().Profiles[i].ID == prof.ID {
			s.Data().Profiles[i].DeviceCert = cert
		}
	}
	if err := s.Save(); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "certificate renewed (serial unchanged — allowlist intact)")
	return 0, nil
}

func cmdExport(args []string, stdin io.Reader, stdout io.Writer) (int, error) {
	if len(args) != 1 {
		return 1, errors.New("usage: vpsctl export <file.vpx>")
	}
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
	if err := os.WriteFile(args[0], blob, 0o600); err != nil {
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

// syncTimeout is the serve-side pairing window (spec §6.5: only the serving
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
	for _, ip := range lanIPs() {
		fmt.Fprintf(stdout, "  %s\n", net.JoinHostPort(ip, fmt.Sprint(port)))
	}
	fmt.Fprintf(stdout, "pairing code: %s\nexpires in %s, single use\n", client.FormatCode(code), syncTimeout)
	_, err = client.SyncServe(l, code, *s.Data(), syncTimeout)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "sync complete")
	return 0, nil
}

// lanIPs lists non-loopback IPv4 candidates for the printed sync address.
func lanIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil {
				continue
			}
			out = append(out, ipnet.IP.String())
		}
	}
	return out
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
