package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vpscontroller/internal/atomicfile"
)

// Default connection/session limits, used when config.json omits them.
const (
	DefaultMaxSessions         = 1
	DefaultMaxConnections      = 128
	DefaultMaxConnectionsPerIP = 4
	DefaultMaxHandshakes       = 16
)

// Device is one enrolled client identity (public material only).
type Device struct {
	Name       string    `json:"name"`
	Serial     string    `json:"serial"`
	TlsPub     []byte    `json:"tls_pub"`   // SPKI pin
	NoisePub   []byte    `json:"noise_pub"` // Noise static public key
	EnrolledAt time.Time `json:"enrolled_at"`
}

// Server is the non-secret server config (config.json).
type Server struct {
	Host                string `json:"host"`
	IP                  string `json:"ip,omitempty"`            // public IP (direct, no reverse proxy)
	ReverseProxy        bool   `json:"reverse_proxy,omitempty"` // domain reachable via nginx/etc
	Bind                string `json:"bind"`
	DefaultProtocol     string `json:"default_protocol,omitempty"` // "" = all five transports; a named protocol = server listens only on it
	WSPath              string `json:"ws_path,omitempty"`          // WebSocket upgrade path (default /ws)
	Port                int    `json:"port"`                       // app port: TCP mux bind + the port clients dial
	Salt                []byte `json:"salt"`
	HandshakeSec        int    `json:"handshake_sec"`
	IdleSec             int    `json:"idle_sec"`
	MaxSessions         int    `json:"max_sessions"`
	MaxConnections      int    `json:"max_connections"`
	MaxConnectionsPerIP int    `json:"max_connections_per_ip"`
	MaxHandshakes       int    `json:"max_handshakes"`
	MaxTransferBytes    int64  `json:"max_transfer_bytes"`
	EnrollmentClosed    bool   `json:"enrollment_closed"` // H2 window
	// Hardened enables hardened AEAD framing (hf1) on streams: the server
	// advertises it in its Ack and both ends switch after the Ack. Off by
	// default so an existing client keeps talking to an updated daemon.
	Hardened   bool     `json:"hardened,omitempty"`
	Authorized []Device `json:"authorized"`
}

func configPath(dir string) string { return filepath.Join(dir, "config.json") }

// Load reads config.json after running the permission guard.
func Load(dir string) (*Server, error) {
	if err := CheckPerms(dir); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(configPath(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("config not found — run vpsctld init")
		}
		return nil, err
	}
	var s Server
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("config corrupt: %w", err)
	}
	s.ApplyDefaults()
	if err := s.validateLimits(); err != nil {
		return nil, err
	}
	return &s, nil
}

// loadNoPerms reads config.json without the permission guard — used only at
// init time while files are still being written.
func loadNoPerms(dir string) (*Server, error) {
	b, err := os.ReadFile(configPath(dir))
	if err != nil {
		return nil, err
	}
	var s Server
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	s.ApplyDefaults()
	if err := s.validateLimits(); err != nil {
		return nil, err
	}
	return &s, nil
}

// NormalizeDefaultProtocol validates a server listen protocol and returns
// its stored form: "" and "all" both mean all five transports and normalize
// to "". A named protocol (tcp|ws|grpc|wsn|http) is returned unchanged.
func NormalizeDefaultProtocol(p string) (string, error) {
	switch p {
	case "", "all":
		return "", nil
	case "tcp", "ws", "grpc", "wsn", "http":
		return p, nil
	default:
		return "", fmt.Errorf("%q is not a known protocol (tcp, ws, grpc, wsn, http, all)", p)
	}
}

// ApplyDefaults fills omitted values with their historical defaults.
func (s *Server) ApplyDefaults() {
	// "" (or the alias "all") means the server listens on all five
	// transports. Absent/"all" must NOT invent "tcp": a named value in an
	// old file (e.g. default_protocol:"tcp" written by older builds) now
	// literally means tcp-only.
	if s.DefaultProtocol == "all" {
		s.DefaultProtocol = ""
	}
	if s.WSPath == "" {
		s.WSPath = "/ws"
	}
	if s.Port == 0 {
		s.Port = 443
	}
	if s.Bind == "" {
		s.Bind = "0.0.0.0"
	}
	if s.HandshakeSec == 0 {
		s.HandshakeSec = 5
	}
	if s.IdleSec == 0 {
		s.IdleSec = 600
	}
	if s.MaxSessions == 0 {
		s.MaxSessions = DefaultMaxSessions
	}
	if s.MaxConnections == 0 {
		s.MaxConnections = DefaultMaxConnections
	}
	if s.MaxConnectionsPerIP == 0 {
		s.MaxConnectionsPerIP = DefaultMaxConnectionsPerIP
	}
	if s.MaxHandshakes == 0 {
		s.MaxHandshakes = DefaultMaxHandshakes
	}
	if s.MaxTransferBytes == 0 {
		s.MaxTransferBytes = 10 << 30
	}
}

func (s *Server) validateLimits() error {
	for _, f := range []struct {
		name string
		v    int
	}{
		{"max_sessions", s.MaxSessions},
		{"max_connections", s.MaxConnections},
		{"max_connections_per_ip", s.MaxConnectionsPerIP},
		{"max_handshakes", s.MaxHandshakes},
	} {
		if f.v < 1 {
			return fmt.Errorf("%s must be positive", f.name)
		}
	}
	return nil
}

// ValidateWSPath enforces the one shape the server branches, the cleartext
// classifier and every client must agree on.
func ValidateWSPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") {
		return errors.New(`ws path must start with "/"`)
	}
	if len(p) > 128 {
		return errors.New("ws path too long (max 128 characters)")
	}
	if strings.ContainsAny(p, " \t\r\n?\\#") {
		return errors.New("ws path must not contain spaces, ?, \\, or #")
	}
	return nil
}

// Save writes config.json atomically (temp + rename), mode 0600.
func (s *Server) Save(dir string) error {
	s.ApplyDefaults()
	if err := s.validateLimits(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(configPath(dir), b, 0o600)
}

// CheckPerms enforces dir 0700 (root-owned when running as root) and 0600 on
// every file under keys/ (exact wording).
func CheckPerms(dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if st.Mode().Perm() != 0o700 {
		return errors.New("dataDir permissions too open — must be 0700 root-owned")
	}
	if err := CheckDataDirOwner(dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "keys"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, "keys", e.Name())
		fs, err := os.Stat(p)
		if err != nil {
			return err
		}
		if fs.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("insecure permissions on %q — run chmod 600 %q", p, p)
		}
	}
	return nil
}

// writeFileAtomic writes data to a temp file in the same dir and renames it.
// Both the file and the directory are fsync'd (M-3): without a dir fsync a
// crash right after the rename can lose the rename itself on ext4 delayed
// allocation — for verifier/config this means a daemon that will not start.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return atomicfile.Write(path, data, mode)
}
