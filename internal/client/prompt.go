package client

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// Prompter reads answers from a shared stdin stream: line echoes for
// ordinary prompts, no-echo on a TTY for secrets. One Prompter must serve
// every prompt of a command; TTY lines are read byte-at-a-time so nothing
// is buffered ahead of a subsequent Secret read.
type Prompter struct {
	f  *os.File
	br *bufio.Reader
	w  io.Writer
}

// NewPrompter wraps stdin/stdout. When stdin is a terminal, Secret reads
// without echo (spec §5.2-style prompts); otherwise both read lines (tests,
// pipes).
func NewPrompter(stdin io.Reader, stdout io.Writer) *Prompter {
	p := &Prompter{w: stdout}
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		p.f = f
	} else {
		p.br = bufio.NewReader(stdin)
	}
	return p
}

// Out is where prompts and notices are written.
func (p *Prompter) Out() io.Writer { return p.w }

// Line prints label and reads one echoed line.
func (p *Prompter) Line(label string) (string, error) {
	fmt.Fprint(p.w, label)
	if p.f != nil {
		return p.readTTYLine()
	}
	return p.readLine()
}

// Secret prints label and reads a passphrase without echo on a TTY.
func (p *Prompter) Secret(label string) (string, error) {
	fmt.Fprint(p.w, label)
	if p.f != nil {
		b, err := term.ReadPassword(int(p.f.Fd()))
		fmt.Fprintln(p.w)
		return string(b), err
	}
	return p.readLine()
}

// Confirm asks a [y/N] question.
func (p *Prompter) Confirm(label string) (bool, error) {
	ans, err := p.Line(label)
	if err != nil {
		return false, err
	}
	ans = strings.ToLower(strings.TrimSpace(ans))
	return ans == "y" || ans == "yes", nil
}

func (p *Prompter) readLine() (string, error) {
	line, err := p.br.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (p *Prompter) readTTYLine() (string, error) {
	var b []byte
	tmp := make([]byte, 1)
	for {
		n, err := p.f.Read(tmp)
		if n > 0 {
			if tmp[0] == '\n' {
				break
			}
			b = append(b, tmp[0])
		}
		if err != nil {
			if len(b) > 0 {
				break
			}
			return "", err
		}
	}
	return strings.TrimRight(string(b), "\r"), nil
}
