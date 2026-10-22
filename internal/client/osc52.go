package client

// oscFilter strips clipboard/title/hyperlink rewrite sequences from a byte
// stream on every output path (spec §4.14), and — for output that does not
// drive a live PTY — terminal mode reconfiguration as well (M-2):
//
//   - OSC, DCS, APC, PM and SOS strings are dropped on every path,
//     including OSC 52 clipboard writes, OSC 0/2 title rewrites, and OSC 8
//     hyperlink injection. The C1 forms (0x90/0x98/0x9b/0x9d/0x9e/0x9f) are
//     handled too, so an 8-bit control cannot bypass the filter.
//   - DEC private-mode CSI toggles (ESC [ ? … h|l): dropped whole for non-PTY
//     output (`run` results, recorded transcripts) — bracketed paste, focus
//     reporting, alt-screen and flow-control modes belong to the local
//     operator, never to remote stdout. A live PTY shell (newPTYFilter) passes
//     them through instead: full-screen programs cannot function without
//     them, and stripping them silently breaks vim/less/tmux. The documented
//     M-2 residual risk: during an interactive session a hostile server can
//     still reconfigure the operator's terminal modes (alt-screen, bracketed
//     paste, cursor visibility); clipboard and title writes remain impossible
//     because OSC is stripped on every path.
//
// Everything else (colors, cursor movement, ordinary CSI) passes through so
// the terminal renders normally. The state machine persists across frames, so
// a sequence split across Stdout chunks is still filtered; bytes held when the
// stream ends are dropped rather than emitted.
//
// NewOSCFilter returns the strict filter (OSC + private-mode CSI stripped):
// the `run` frame loops and other non-PTY output. The live shell builds
// the PTY variant via newPTYFilter; the TUI REPL renders through
// NewTUIFilter.
func NewOSCFilter() func([]byte) []byte {
	f := &oscFilter{}
	return f.filter
}

// newPTYFilter returns the live-shell filter: OSC sequences are still
// stripped (spec §4.14), but DEC private-mode CSI toggles pass through so
// interactive full-screen programs keep working (M-2 residual risk, see the
// oscFilter comment). Used when the shell owns the raw terminal (standalone
// `vpsctl shell`).
func newPTYFilter() *oscFilter {
	return &oscFilter{allowPrivateMode: true}
}

// NewTUIFilter returns the filter for output rendered inside the TUI REPL
// (spec §4.14): OSC is stripped, every CSI except SGR color (ESC [ … m) is
// swallowed, and carriage returns are dropped — the REPL pane is a
// line-based view inside bubbletea's alt-screen, so cursor moves,
// alt-screen toggles, and DEC private modes from the remote would corrupt
// the TUI, and \r would overwrite the start of the current line. Cost:
// full-screen programs (vim/htop/tmux) don't render correctly; use
// standalone `vpsctl shell` for those.
func NewTUIFilter() func([]byte) []byte {
	f := &oscFilter{sgrOnly: true}
	return f.filter
}

type oscFilter struct {
	state int
	// allowPrivateMode passes ESC [ ? … h|l through untouched instead of
	// swallowing them (live PTY only — stripping is the default).
	allowPrivateMode bool
	// sgrOnly (TUI-embedded shell): only ESC [ … m (SGR color) passes;
	// every other CSI is swallowed whole.
	sgrOnly bool
	// csiBuf holds the parameter bytes of an in-progress CSI sequence so
	// that an SGR can be re-emitted intact (sgrOnly mode).
	csiBuf []byte
}

const (
	oscGround    = iota
	oscEsc       // saw ESC — deciding
	oscBody      // inside ESC ] …
	oscEscInBody // saw ESC inside OSC — possible ST terminator
	csiGround    // saw ESC [ — deciding whether it is a private-mode toggle
	csiPrivate   // inside ESC [ ? <digits>, awaiting the final byte
	csiSGR       // sgrOnly: inside ESC [ <params>, awaiting final byte
	utf8C1Lead   // saw 0xC2 — possible UTF-8 encoding of a C1 control
	oscC1Lead    // saw 0xC2 inside a control string — possible UTF-8 ST
)

// c1 handles one C1 control byte (raw or the low byte of a UTF-8 C2 pair).
// CSI is reconstructed for live PTY/TUI modes; strings are swallowed.
func (f *oscFilter) c1(b byte, out *[]byte) {
	switch b {
	case 0x9b: // CSI
		if f.allowPrivateMode {
			*out = append(*out, 0x1b, '[')
			f.state = oscGround
		} else if f.sgrOnly {
			f.csiBuf = f.csiBuf[:0]
			f.state = csiSGR
		} else {
			f.state = csiGround
		}
	case 0x9d: // OSC
		f.state = oscBody
	case 0x90, 0x98, 0x9e, 0x9f: // DCS / SOS / PM / APC
		f.state = oscBody
	case 0x9c: // ST on its own — nothing to terminate
		f.state = oscGround
	default: // other C1 controls
		f.state = oscGround
	}
}

func (f *oscFilter) filter(p []byte) []byte {
	var out []byte
	for _, b := range p {
		// TUI embed: drop carriage returns — the pane renders line-based
		// text and \r would overwrite the start of the current line.
		if f.sgrOnly && b == '\r' {
			continue
		}
		switch f.state {
		case oscGround:
			switch {
			case b == 0x1b:
				f.state = oscEsc
			case b == 0xc2: // UTF-8 lead for U+0080..U+009F
				f.state = utf8C1Lead
			case b >= 0x80 && b <= 0x9f: // raw C1 control
				f.c1(b, &out)
			default:
				out = append(out, b)
			}
			continue
		case utf8C1Lead:
			if b >= 0x80 && b <= 0x9f {
				f.c1(b, &out)
			} else {
				out = append(out, 0xc2, b)
				f.state = oscGround
			}
			continue
		case oscEsc:
			switch b {
			case ']':
				f.state = oscBody
				continue // ESC ] emitted never — start of OSC
			case 'P', 'X', '^', '_': // DCS / SOS / PM / APC
				f.state = oscBody
				continue
			case '[':
				if f.allowPrivateMode {
					// Live PTY (M-2): reconstruct the held ESC [ and let
					// every byte that follows pass through untouched.
					out = append(out, 0x1b, '[')
					f.state = oscGround
					continue
				}
				if f.sgrOnly {
					// TUI embed: buffer params; emit only if final byte is m.
					f.csiBuf = f.csiBuf[:0]
					f.state = csiSGR
					continue
				}
				f.state = csiGround
				continue // ESC [ — decided below in csiGround
			default:
				// Not an OSC/CSI: emit the ESC and this byte verbatim.
				out = append(out, 0x1b, b)
				f.state = oscGround
			}
		case oscBody:
			switch b {
			case 0x07, 0x9c: // BEL / C1 ST terminator
				f.state = oscGround
			case 0x1b:
				f.state = oscEscInBody
			case 0xc2: // possible UTF-8 C1 ST (U+009C)
				f.state = oscC1Lead
			}
		case oscC1Lead:
			if b == 0x9c {
				f.state = oscGround
			} else {
				f.state = oscBody
			}
		case oscEscInBody:
			if b == '\\' { // ST (ESC \) terminates
				f.state = oscGround
			} else {
				f.state = oscBody // stray ESC inside OSC — keep scanning
			}
		case csiGround:
			if b == '?' { // DEC private-mode sequence: ESC [ ? … h|l
				f.state = csiPrivate
				// Swallow whole (M-2): the operator's terminal modes are
				// local state; remote output must not toggle them.
				continue
			}
			out = append(out, 0x1b, '[', b) // normal CSI passthrough
			f.state = oscGround
		case csiPrivate:
			switch {
			case b >= '0' && b <= '9', b == ';', b == '$', b == '>':
				// parameter bytes — keep swallowing
			case b == 'h' || b == 'l' || b == 'p' || b == 'n':
				f.state = oscGround // final byte — sequence fully dropped
			case b == 0x1b:
				f.state = oscEsc // aborted sequence — resync on the ESC
			default:
				f.state = oscGround // stray byte: sequence ends, byte dropped
			}
		case csiSGR:
			// TUI embed: only ESC [ … m (SGR color) is emitted; every other
			// CSI (cursor move, erase, alt-screen, private mode) is swallowed.
			switch {
			case b >= '0' && b <= '9', b == ';', b == '?', b == ' ', b == '"', b == '\'':
				// parameter / intermediate bytes — buffer them
				f.csiBuf = append(f.csiBuf, b)
			case b == 'm':
				out = append(out, 0x1b, '[')
				out = append(out, f.csiBuf...)
				out = append(out, 'm')
				f.state = oscGround
			case b == 0x1b:
				f.state = oscEsc // aborted — resync
			default:
				f.state = oscGround // non-SGR final byte — swallowed
			}
		}
	}
	return out
}
