// Package shellpalette renders the Ctrl+P command picker inside a live
// shell handover. It owns the alternate screen while active and reads keys
// from the same raw terminal the shell uses; callers pass the resulting
// expanded command to the PTY.
package shellpalette

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"vpscontroller/internal/cmdtmpl"
	"vpscontroller/internal/display"
)

// Item is one saved command shown in the picker.
type Item struct {
	Name   string
	Cmd    string
	Global bool
}

// Config enables the picker for a shell session. A nil Config means the
// client leaves Ctrl+P untouched (CLI shell without the TUI).
type Config struct {
	Items []Item
}

// Keys is the byte source the picker reads. Next blocks for a byte;
// NextTimeout gives up after d (used to tell a lone Esc from an arrow
// sequence). Implementations must not read ahead.
type Keys interface {
	Next() (byte, error)
	NextTimeout(d time.Duration) (byte, bool)
}

const escWait = 30 * time.Millisecond

const (
	listStep = iota
	argStep
)

// ANSI SGR used to give the two-line rows a title/subtitle hierarchy.
// "Smaller" text is emulated with dim, since terminals have no font sizes.
const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"
	ansiRev   = "\x1b[7m"
)

// crlf is the only safe line break here: the palette draws while the shell
// owns the terminal in raw mode, where ONLCR is off and a bare \n drops a
// line without returning the carriage (rows would staircase to the right).
const crlf = "\r\n"

type palette struct {
	items  []Item
	cols   int
	rows   int
	step   int
	sel    int
	offset int
	item   Item
	args   []string
	argIdx int
	values map[string]string
	buf    string
	err    string
}

// Run shows the picker until the operator selects a command (ok=true) or
// cancels. It always restores the alternate screen. The returned line is
// expanded and shell-quoted, without a trailing newline.
func Run(cfg *Config, keys Keys, w io.Writer) (string, bool) {
	if cfg == nil {
		return "", false
	}
	cols, rows := 80, 24
	if c, r, err := term.GetSize(int(os.Stdout.Fd())); err == nil && c > 0 && r > 0 {
		cols, rows = c, r
	}
	p := &palette{items: cfg.Items, cols: cols, rows: rows}
	return p.run(keys, w)
}

func (p *palette) run(keys Keys, w io.Writer) (string, bool) {
	fmt.Fprint(w, "\x1b[?1049h\x1b[?25l")
	defer fmt.Fprint(w, "\x1b[?25h\x1b[?1049l")
	for {
		p.draw(w)
		key, err := readKey(keys)
		if err != nil {
			return "", false
		}
		if line, ok, done := p.handle(key); done {
			return line, ok
		}
	}
}

func (p *palette) handle(key string) (string, bool, bool) {
	if p.step == argStep {
		switch key {
		case "cancel", "esc":
			return "", false, true
		case "enter":
			return p.enter()
		case "backspace":
			r := []rune(p.buf)
			if len(r) > 0 {
				p.buf = string(r[:len(r)-1])
			}
		case "up", "down":
			// No history; keep the current input.
		default:
			if r, _ := utf8.DecodeRuneInString(key); r >= 0x20 {
				p.buf += key
			}
		}
		return "", false, false
	}
	switch key {
	case "cancel", "esc":
		return "", false, true
	case "up", "k":
		if p.sel > 0 {
			p.sel--
		}
	case "down", "j":
		if p.sel < len(p.items)-1 {
			p.sel++
		}
	case "enter":
		return p.enter()
	}
	return "", false, false
}

func (p *palette) enter() (string, bool, bool) {
	if p.step == listStep {
		if len(p.items) == 0 {
			return "", false, true
		}
		item := p.items[p.sel]
		args, err := cmdtmpl.Parse(item.Cmd)
		if err != nil {
			p.err = err.Error()
			return "", false, false
		}
		if len(args) == 0 {
			return p.expand(item.Cmd, nil)
		}
		p.step = argStep
		p.item = item
		p.args = args
		p.argIdx = 0
		p.values = map[string]string{}
		p.buf = ""
		p.err = ""
		return "", false, false
	}
	p.values[p.args[p.argIdx]] = p.buf
	p.buf = ""
	p.argIdx++
	if p.argIdx < len(p.args) {
		return "", false, false
	}
	return p.expand(p.item.Cmd, p.values)
}

func (p *palette) expand(tmpl string, values map[string]string) (string, bool, bool) {
	line, err := cmdtmpl.Expand(tmpl, values)
	if err != nil {
		p.err = err.Error()
		return "", false, false
	}
	return line, true, true
}

func (p *palette) draw(w io.Writer) {
	var b strings.Builder
	b.WriteString("\x1b[H\x1b[2J")
	if p.step == argStep {
		b.WriteString("commands" + crlf + crlf)
		fmt.Fprintf(&b, "argument %d/%d: %s%s%s> %s_%s",
			p.argIdx+1, len(p.args), display.Text(p.args[p.argIdx]),
			crlf, crlf, display.Text(p.buf), crlf)
		if p.err != "" {
			b.WriteString(crlf + p.err + crlf)
		}
		b.WriteString(crlf + "Enter next   Esc cancel" + crlf)
		fmt.Fprint(w, b.String())
		return
	}
	b.WriteString("commands" + crlf + crlf)
	if len(p.items) == 0 {
		b.WriteString("(no saved commands for this profile)" + crlf + crlf + "Esc close" + crlf)
		fmt.Fprint(w, b.String())
		return
	}
	// Two lines per command, so half as many fit on screen.
	visible := (p.rows - 6) / 2
	if visible < 3 {
		visible = 3
	}
	if p.sel < p.offset {
		p.offset = p.sel
	}
	if p.sel >= p.offset+visible {
		p.offset = p.sel - visible + 1
	}
	for i := p.offset; i < len(p.items) && i < p.offset+visible; i++ {
		item := p.items[i]
		scope := ""
		if item.Global {
			scope = " [G]"
		}
		// Name = title line; command = dim subtitle. Clip the title so a
		// long name can never wrap into its own subtitle.
		title := clip(display.Text(item.Name)+scope, max(20, p.cols-2))
		subtitle := display.Text(clip(item.Cmd, max(20, p.cols-4)))
		if i == p.sel {
			b.WriteString(ansiRev + "> " + title + ansiReset + crlf)
		} else {
			b.WriteString(ansiBold + "  " + title + ansiReset + crlf)
		}
		b.WriteString("  " + ansiDim + subtitle + ansiReset + crlf)
	}
	if p.err != "" {
		b.WriteString(crlf + p.err + crlf)
	}
	b.WriteString(crlf + "↑/↓ j/k move   Enter select   Esc cancel" + crlf)
	fmt.Fprint(w, b.String())
}

// readKey decodes one key or rune. Arrow keys arrive as ESC [ A/B.
func readKey(keys Keys) (string, error) {
	b, err := keys.Next()
	if err != nil {
		return "", err
	}
	switch b {
	case 0x03:
		return "cancel", nil
	case 0x1b:
		n, ok := keys.NextTimeout(escWait)
		if !ok {
			return "esc", nil
		}
		if n != '[' {
			return "esc", nil
		}
		c, ok := keys.NextTimeout(escWait)
		if !ok {
			return "esc", nil
		}
		switch c {
		case 'A':
			return "up", nil
		case 'B':
			return "down", nil
		}
		return "esc", nil
	case '\r', '\n':
		return "enter", nil
	case 0x7f, 0x08:
		return "backspace", nil
	}
	if b < utf8.RuneSelf {
		return string(b), nil
	}
	buf := []byte{b}
	for !utf8.FullRune(buf) {
		c, err := keys.Next()
		if err != nil {
			return "", err
		}
		buf = append(buf, c)
	}
	r, _ := utf8.DecodeRune(buf)
	return string(r), nil
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
