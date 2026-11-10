package vault

import "time"

// Profile is one enrolled VPS identity (spec §6.1).
type Profile struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Host             string    `json:"host"`
	IP               string    `json:"ip,omitempty"`            // public IP (direct, no reverse proxy)
	ReverseProxy     bool      `json:"reverse_proxy,omitempty"` // domain reachable via nginx/etc
	WSPath           string    `json:"ws_path,omitempty"`       // WebSocket upgrade path (default /ws)
	DialHostOverride string    `json:"dial_host,omitempty"`     // operator pin: dial this, keep Host as cert identity
	Port             int       `json:"port"`
	ServerVerifyCA   []byte    `json:"server_verify_ca"`
	DeviceKey        []byte    `json:"device_key"`
	DeviceCert       []byte    `json:"device_cert"`
	NoiseClientPriv  []byte    `json:"noise_client_priv"`
	NoiseServerPub   []byte    `json:"noise_server_pub"`
	Passphrase       []byte    `json:"passphrase"`
	Salt             []byte    `json:"salt"`
	AuthorizedSerial string    `json:"authorized_serial"`
	UpdatedAt        time.Time `json:"updated_at"`

	// Connect pins the dial address for one invocation ("domain"/"ip"/"").
	// It is deliberately not serialized: it is a per-command preference, not
	// profile state, so it never reaches the vault file or a LAN sync.
	Connect string `json:"-"`

	// ConnectDialHost is the per-invocation --dial-host pin: dial this address
	// instead of resolving Host/IP, while the cert identity stays Host. Like
	// Connect it is session-only — never serialized to the vault file.
	ConnectDialHost string `json:"-"`

	// DialProto pins the transport for single-dial entries (RunOnce/Put/Get)
	// to one protocol ("tcp" etc). Session-only, like Connect — the
	// retry/walk paths (retryRun/shellLoop) pin via their own arguments.
	DialProto string `json:"-"`
}

// ApplyConnect returns p with the stored dial override dropped when an
// explicit --connect preference is given. The flag is this run's choice and
// must not be silently overridden by a pin left on the profile; a session
// --dial-host is more specific still and always wins.
func (p Profile) ApplyConnect(connect string) Profile {
	if connect != "" && p.ConnectDialHost == "" {
		p.DialHostOverride = ""
	}
	return p
}

// DialPin is the explicit "dial this exact address" pin, if any: the
// per-invocation --dial-host first, then the stored profile override. The
// value is host or host:port; empty when neither is set. TLS identity is
// never taken from here — see IdentityHost.
func (p Profile) DialPin() string {
	if p.ConnectDialHost != "" {
		return p.ConnectDialHost
	}
	return p.DialHostOverride
}

// DialHost is the address to actually connect to: the dial pin when set
// (session --dial-host, then the stored profile override), else the Connect
// pin ("ip"/"domain"), else the domain (Host), else the public IP. TLS
// identity is unaffected — that comes from IdentityHost, so the cert is
// verified against the domain even when we dial by an arbitrary address.
func (p Profile) DialHost() string {
	if pin := p.DialPin(); pin != "" {
		return pin
	}
	switch p.Connect {
	case "ip":
		if p.IP != "" {
			return p.IP
		}
	case "domain":
		if p.Host != "" {
			return p.Host
		}
	}
	if p.Host != "" {
		return p.Host
	}
	return p.IP
}

// IdentityHost is the name the server cert must present — the TLS
// ServerName. It is the domain whenever one was enrolled; the IP only when
// the server has no domain (direct-dial, no reverse proxy).
func (p Profile) IdentityHost() string {
	if p.Host != "" {
		return p.Host
	}
	return p.IP
}

// WSPathOrDefault is the WebSocket upgrade path to use for this server;
// profiles enrolled before the field existed mean the historical /ws.
func (p Profile) WSPathOrDefault() string {
	if p.WSPath == "" {
		return "/ws"
	}
	return p.WSPath
}

// SessionRec is a recorded session. Transcript holds stdout only — stdin is
// never recorded (spec §4.14).
type SessionRec struct {
	ID          string    `json:"id"`
	ProfileID   string    `json:"profile_id"`
	Kind        string    `json:"kind"` // shell|run|put|get
	Name        string    `json:"name"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Transcript  []byte    `json:"transcript_b64"`
	ExitCode    int       `json:"exit_code"`
	TransferLog []string  `json:"transfer_log,omitempty"`
}

// Command is a saved command template. ProfileID empty means global; Deleted
// is a tombstone so a LAN sync with a peer that still has the command cannot
// resurrect it. Cmd uses {name} placeholders (internal/cmdtmpl).
type Command struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Cmd       string    `json:"cmd"`
	ProfileID string    `json:"profile_id,omitempty"`
	Deleted   bool      `json:"deleted,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Settings are global client settings. UpdatedAt stamps the last change so
// LAN sync can pick the newer side (spec §6.5); zero loses to any real time.
// The DNS fields are optional: empty means the built-in DoH default
// (https://8.8.8.8/dns-query + Host dns.google) for URL/transport, and
// "auto" for the modes.
type Settings struct {
	DefaultProfile string    `json:"default_profile"`
	DownloadDir    string    `json:"download_dir"`
	DNSMode        string    `json:"dns_mode,omitempty"`        // auto | doh | system
	DoHURL         string    `json:"doh_url,omitempty"`         // https://8.8.8.8/dns-query
	DoHServerName  string    `json:"doh_server_name,omitempty"` // TLS SNI; empty = URL host
	DoHHost        string    `json:"doh_host,omitempty"`        // HTTP Host; empty = URL host
	DoHBootstrap   string    `json:"doh_bootstrap,omitempty"`   // dial this address; empty = URL host
	ECH            string    `json:"ech,omitempty"`             // auto | on | off
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

// Data is the vault body.
type Data struct {
	Profiles []Profile    `json:"profiles"`
	Sessions []SessionRec `json:"sessions"`
	Commands []Command    `json:"commands"`
	Settings Settings     `json:"settings"`
}

// Clone deep-copies the vault body, including every byte slice and session
// log, so a snapshot can be read by a sync goroutine while the TUI edits the
// live store.
func (d Data) Clone() Data {
	out := Data{
		Profiles: make([]Profile, len(d.Profiles)),
		Sessions: make([]SessionRec, len(d.Sessions)),
		Commands: append([]Command(nil), d.Commands...),
		Settings: d.Settings,
	}
	for i, p := range d.Profiles {
		p.ServerVerifyCA = append([]byte(nil), p.ServerVerifyCA...)
		p.DeviceKey = append([]byte(nil), p.DeviceKey...)
		p.DeviceCert = append([]byte(nil), p.DeviceCert...)
		p.NoiseClientPriv = append([]byte(nil), p.NoiseClientPriv...)
		p.NoiseServerPub = append([]byte(nil), p.NoiseServerPub...)
		p.Passphrase = append([]byte(nil), p.Passphrase...)
		p.Salt = append([]byte(nil), p.Salt...)
		out.Profiles[i] = p
	}
	for i, r := range d.Sessions {
		r.Transcript = append([]byte(nil), r.Transcript...)
		r.TransferLog = append([]string(nil), r.TransferLog...)
		out.Sessions[i] = r
	}
	return out
}
