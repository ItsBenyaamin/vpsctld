package client

// oscFilter strips clipboard/title/hyperlink rewrite sequences from a byte
// stream on every output path (spec §4.14), and — for output that does not
// drive a live PTY — terminal mode reconfiguration as well (M-2):
//
//   - OSC sequences (ESC ] … BEL/ST): every OSC is dropped on every path,
//     including OSC 52 clipboard writes, OSC 0/2 title rewrites, and OSC 8
//     hyperlink injection.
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
// TUI transcript recording and the `run` frame loops. The live shell builds
// the PTY variant via newPTYFilter.
func NewOSCFilter() func([]byte) []byte {
	f := &oscFilter{}
	return f.filter
}

// newPTYFilter returns the live-shell filter: OSC sequences are still
// stripped (spec §4.14), but DEC private-mode CSI toggles pass through so
// interactive full-screen programs keep working (M-2 residual risk, see the
// oscFilter comment).
func newPTYFilter() *oscFilter {
	return &oscFilter{allowPrivateMode: true}
}

type oscFilter struct {
	state int
	// allowPrivateMode passes ESC [ ? … h|l through untouched instead of
	// swallowing them (live PTY only — stripping is the default).
	allowPrivateMode bool
}

const (
	oscGround    = iota
	oscEsc       // saw ESC — deciding
	oscBody      // inside ESC ] …
	oscEscInBody // saw ESC inside OSC — possible ST terminator
	csiGround    // saw ESC [ — deciding whether it is a private-mode toggle
	csiPrivate   // inside ESC [ ? <digits>, awaiting the final byte
)

func (f *oscFilter) filter(p []byte) []byte {
	var out []byte
	for _, b := range p {
		switch f.state {
		case oscGround:
			if b == 0x1b {
				f.state = oscEsc
				continue
			}
			out = append(out, b)
		case oscEsc:
			switch b {
			case ']':
				f.state = oscBody
				continue // ESC ] emitted never — start of OSC
			case '[':
				if f.allowPrivateMode {
					// Live PTY (M-2): reconstruct the held ESC [ and let
					// every byte that follows pass through untouched.
					out = append(out, 0x1b, '[')
					f.state = oscGround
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
			case 0x07: // BEL terminator
				f.state = oscGround
			case 0x1b:
				f.state = oscEscInBody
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
		}
	}
	return out
}
