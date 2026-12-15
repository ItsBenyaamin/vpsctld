package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

// Prompt styling: bold white for the question,
// dim gray for what the user typed or accepted. lipgloss degrades to plain
// text on its own when stdout is not a TTY or NO_COLOR is set, so every
// prompt below is safe to pipe into a script or a test.
var (
	promptStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	valueStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	fallbackHint = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
)

// askLine prints a bold prompt and reads one line. An empty answer returns
// def (the inline fallback shown in the prompt); def=="" makes the answer
// required.
func askLine(br *bufio.Reader, out io.Writer, label, def string) (string, error) {
	hint := ""
	if def != "" {
		hint = fallbackHint.Render(" [" + def + "]")
	}
	fmt.Fprint(out, promptStyle.Render(label)+hint+" ")
	line, err := br.ReadString('\n')
	if err != nil && line == "" {
		// A clean EOF with nothing left in the buffer is end-of-input, not a
		// failed read. Returning the default here is what lets a piped
		// sequence of newlines (and a final line with no trailing newline)
		// terminate instead of spinning on a reader that can only give EOF.
		if err == io.EOF {
			return def, nil
		}
		return "", err
	}
	ans := strings.TrimSpace(line)
	if ans == "" {
		return def, nil
	}
	fmt.Fprintln(out, valueStyle.Render("  → "+ans))
	return ans, nil
}

// askSecret reads a passphrase without echo when stdin is a TTY, falling
// back to an ordinary line otherwise (pipes, tests). br is the shared line
// reader — it MUST be shared across every prompt of one command, or the
// first read buffers the remaining lines and the next prompt sees EOF.
func askSecret(br *bufio.Reader, stdin io.Reader, out io.Writer, label string) (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(out, promptStyle.Render(label)+" ")
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(out)
		return string(b), err
	}
	return askLine(br, out, label, "")
}

// askBool asks a yes/no question with a default, looping until it gets one.
func askBool(br *bufio.Reader, out io.Writer, label string, def bool) (bool, error) {
	fallback := "n"
	if def {
		fallback = "y"
	}
	for {
		ans, err := askLine(br, out, label+" (y/n)", fallback)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(ans) {
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		fmt.Fprintln(out, promptStyle.Render("  please answer y or n"))
	}
}

// askPort reads a port, falling back to def, until it parses. lo is the
// lowest accepted value: 0 when the setting means "same as the app port",
// 1 for a real port.
func askPort(br *bufio.Reader, out io.Writer, label string, def, lo int) (int, error) {
	for {
		ans, err := askLine(br, out, label, strconv.Itoa(def))
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(ans)
		if err == nil && n >= lo && n <= 65535 {
			return n, nil
		}
		fmt.Fprintln(out, promptStyle.Render("  please enter a port between "+strconv.Itoa(lo)+" and 65535"))
	}
}

// askLimit reads a positive integer limit, looping until it parses.
func askLimit(br *bufio.Reader, out io.Writer, label string, def int) (int, error) {
	for {
		ans, err := askLine(br, out, label, strconv.Itoa(def))
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(ans)
		if err == nil && n > 0 {
			return n, nil
		}
		fmt.Fprintln(out, promptStyle.Render("  please enter a positive integer"))
	}
}

// askIP reads a public IP address, looping until it parses. Empty is allowed
// only when optional — a reverse-proxy-only setup has no direct dial IP.
func askIP(br *bufio.Reader, out io.Writer, label string, optional bool) (string, error) {
	for {
		ans, err := askLine(br, out, label, "")
		if err != nil {
			return "", err
		}
		if ans == "" && optional {
			return "", nil
		}
		if ans == "" {
			fmt.Fprintln(out, promptStyle.Render("  a public IP is required — clients dial it without the reverse proxy"))
			continue
		}
		if net.ParseIP(ans) != nil {
			return ans, nil
		}
		fmt.Fprintln(out, promptStyle.Render("  please enter a valid IP address (e.g. 203.0.113.7)"))
	}
}

// initSettings is every knob `vpsctld init` accepts. The wizard fills the
// same struct the flag parser produces, so both paths share one Init call.
type initSettings struct {
	dataDir       string
	host          string
	ip            string
	reverseProxy  bool
	port          int
	bind          string
	wsPath        string
	maxSessions   int
	maxConns      int
	maxConnsPerIP int
	maxHandshakes int
	protocol      string
	genPass       bool
	out           string
	force         bool
}

// wizardInit walks the operator through every setting in order, showing the
// flag-provided value as the default so `--interactive` composes with flags
// instead of replacing them.
func wizardInit(stdin io.Reader, out io.Writer, s initSettings) (initSettings, error) {
	br := bufio.NewReader(stdin)
	fmt.Fprintln(out, promptStyle.Render("vpsctld init — press enter to accept the value in [brackets]"))
	fmt.Fprintln(out)

	var err error
	if s.dataDir, err = askLine(br, out, "data directory", s.dataDir); err != nil {
		return s, err
	}
	// The domain is what the server cert is issued for, so ask for it first:
	// it is the name every client verifies, even when they dial the IP.
	if s.host, err = askLine(br, out, "domain (cert identity, blank if none)", s.host); err != nil {
		return s, err
	}
	optionalIP := s.host != ""
	if s.ip, err = askIP(br, out, "public IP (direct dial, blank if reverse-proxied only)", optionalIP); err != nil {
		return s, err
	}
	if s.host != "" {
		if s.reverseProxy, err = askBool(br, out, "is the domain reachable through a reverse proxy?", s.reverseProxy); err != nil {
			return s, err
		}
	}
	if s.port, err = askPort(br, out, "app port (bind + the port clients dial on the IP)", s.port, 1); err != nil {
		return s, err
	}
	if s.bind, err = askLine(br, out, "bind address", s.bind); err != nil {
		return s, err
	}
	if s.wsPath, err = askLine(br, out, "websocket upgrade path", s.wsPath); err != nil {
		return s, err
	}
	if s.maxSessions, err = askLimit(br, out, "max concurrent sessions", s.maxSessions); err != nil {
		return s, err
	}
	if s.maxConns, err = askLimit(br, out, "max concurrent connections", s.maxConns); err != nil {
		return s, err
	}
	if s.maxConnsPerIP, err = askLimit(br, out, "max concurrent connections per IP", s.maxConnsPerIP); err != nil {
		return s, err
	}
	if s.maxHandshakes, err = askLimit(br, out, "max concurrent handshakes", s.maxHandshakes); err != nil {
		return s, err
	}
	protoDef := s.protocol
	if protoDef == "" {
		protoDef = "all"
	}
	if s.protocol, err = askLine(br, out, "listen protocol (all/tcp/ws/grpc/wsn/http; all = all five, clients auto-ladder)", protoDef); err != nil {
		return s, err
	}
	if s.genPass, err = askBool(br, out, "generate a passphrase for me?", s.genPass); err != nil {
		return s, err
	}
	if s.out, err = askLine(br, out, "enrollment file path", s.out); err != nil {
		return s, err
	}
	if s.force, err = askBool(br, out, "overwrite an existing install?", s.force); err != nil {
		return s, err
	}
	return s, nil
}
