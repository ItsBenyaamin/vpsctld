package protocol

// Type is the 1-byte frame type (spec §5.6).
const (
	// FileChunkSize is the data payload per FileChunk frame (spec §5.6).
	FileChunkSize = 64 << 10
	// GRPCChunkSize is the maximum payload per tunnel Chunk message.
	GRPCChunkSize = 16 << 10
)

type Type byte

const (
	TypeHello     Type = 0x01
	TypeChallenge Type = 0x02
	TypeResponse  Type = 0x03
	TypeAck       Type = 0x04

	TypeStdin  Type = 0x10
	TypeStdout Type = 0x11
	TypeResize Type = 0x12
	TypeExit   Type = 0x13
	TypeError  Type = 0x14

	TypeFileOffer Type = 0x20
	TypeFileChunk Type = 0x21
	TypeFileAck   Type = 0x22
	TypeFileDone  Type = 0x23

	TypePing Type = 0x30
	TypePong Type = 0x31
	// TypeDetach is the client's explicit "I am leaving this shell" signal:
	// the server tears the session down now instead of waiting for a
	// transport close that a proxy may never propagate (spec §4.9).
	TypeDetach Type = 0x32
)

// MaxPayload is the absolute ceiling for any frame payload (1 MiB).
const MaxPayload = 1 << 20

const (
	controlCap   = 4 << 10           // control frames (JSON) ≤ 4 KiB
	stdioCap     = 32 << 10          // Stdin/Stdout ≤ 32 KiB
	fileChunkCap = FileChunkSize + 8 // FileChunk ≤ 64 KiB + 8B offset prefix
)

var validTypes = map[Type]bool{
	TypeHello: true, TypeChallenge: true, TypeResponse: true, TypeAck: true,
	TypeStdin: true, TypeStdout: true, TypeResize: true, TypeExit: true, TypeError: true,
	TypeFileOffer: true, TypeFileChunk: true, TypeFileAck: true, TypeFileDone: true,
	TypePing: true, TypePong: true,
	TypeDetach: true,
}

// maxPayloadFor returns the per-type payload cap (spec §4.3, §5.6).
func maxPayloadFor(t Type) int {
	switch t {
	case TypeStdin, TypeStdout:
		return stdioCap
	case TypeFileChunk:
		return fileChunkCap
	default:
		return controlCap
	}
}

// Hello is the client's first post-auth frame (spec §5.6).
type Hello struct {
	Session    string `json:"session"` // enroll|shell|run|put|get
	OpID       string `json:"op_id"`   // required: hex-encoded 16 random bytes
	Ts         int64  `json:"ts"`      // required: client unix seconds, |now-ts| <= 60s
	Cols       int    `json:"cols,omitempty"`
	Rows       int    `json:"rows,omitempty"`
	Cmd        string `json:"cmd,omitempty"`
	Name       string `json:"name,omitempty"`        // put/get target path
	Size       int64  `json:"size,omitempty"`        // put size
	Offset     int64  `json:"offset,omitempty"`      // transfer resume offset
	SHA256     string `json:"sha256,omitempty"`      // whole-file hash
	CSR        []byte `json:"csr,omitempty"`         // enroll: PEM CSR
	NoisePub   []byte `json:"noise_pub,omitempty"`   // enroll: client Noise static pub
	DeviceName string `json:"device_name,omitempty"` // enroll: device name
	Proof      []byte `json:"proof,omitempty"`       // enroll: HMAC bound to nonce + CSR + NoisePub
	Term       string `json:"term,omitempty"`        // shell/run: client TERM (clear, colors)
	ShellID    string `json:"shell_id,omitempty"`    // shell: stable across reconnects — the server resumes the old cwd
	Unzip      bool   `json:"unzip,omitempty"`       // put: the upload is a folder archive
	ZipMode    string `json:"zip_mode,omitempty"`    // put+unzip: "" refuse|merge|replace on an existing folder
}

// Resize requests a PTY window size change.
type Resize struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

// ExitMsg reports process exit.
type ExitMsg struct {
	Code int `json:"code"`
}

// ErrorMsg is the only error frame payload.
type ErrorMsg struct {
	Msg string `json:"msg"`
}

// Ack acknowledges a Hello before execution (spec §5.6, §5.9).
type Ack struct {
	OpID string `json:"op_id"`
	// Caps advertises optional carriage upgrades for the rest of this
	// connection. It is additive: an older client ignores it, and a client
	// that sees no caps keeps the legacy framing.
	Caps []string `json:"caps,omitempty"`
}

// CapHardened advertises hardened AEAD framing (hf1) after the Ack.
const CapHardened = "hf1"

// HasCap reports whether caps contains want.
func HasCap(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

// Offer describes a file transfer.
type Offer struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Offset int64  `json:"offset"`
}

// FileAck acknowledges an offset.
type FileAck struct {
	Offset int64 `json:"offset"`
}

// FileDone carries the final whole-file hash.
type FileDone struct {
	SHA256 string `json:"sha256"`
}
