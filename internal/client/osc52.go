package client

// oscFilter strips OSC 52 clipboard-write sequences (ESC ] 52 … BEL or ST)
// from a byte stream — M6, spec §4.14: remote output can never touch our
// clipboard. The state machine persists across frames, so a sequence split
// across Stdout chunks is still filtered; bytes held when the stream ends are
// dropped rather than emitted.
//
// Only OSC sequences are removed; CSI sequences (cursor movement, colors) and
// every other byte pass through untouched so the terminal renders normally.
// NewOSCFilter returns a stateful OSC 52 filter (spec §4.14) for output paths
// that don't flow through the frame loop (TUI replay rendering).
func NewOSCFilter() func([]byte) []byte {
	f := &oscFilter{}
	return f.filter
}

type oscFilter struct {
	state int
}

const (
	oscGround    = iota
	oscEsc       // saw ESC — deciding
	oscBody      // inside ESC]52 …
	oscEscInBody // saw ESC inside OSC — possible ST terminator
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
			if b == ']' {
				f.state = oscBody
				continue // ESC ] emitted never — start of OSC
			}
			// Not an OSC: emit the ESC and this byte verbatim, stay in ground.
			out = append(out, 0x1b, b)
			f.state = oscGround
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
		}
	}
	return out
}
