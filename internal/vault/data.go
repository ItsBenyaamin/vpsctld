package vault

import "time"

// Profile is one enrolled VPS identity (spec §6.1).
type Profile struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Host             string    `json:"host"`
	Port             int       `json:"port"`
	UDPPort          int       `json:"udp_port"`
	Protocol         string    `json:"protocol"` // starting preference only (§6.3)
	ServerVerifyCA   []byte    `json:"server_verify_ca"`
	DeviceKey        []byte    `json:"device_key"`
	DeviceCert       []byte    `json:"device_cert"`
	NoiseClientPriv  []byte    `json:"noise_client_priv"`
	NoiseServerPub   []byte    `json:"noise_server_pub"`
	Passphrase       []byte    `json:"passphrase"`
	Salt             []byte    `json:"salt"`
	AuthorizedSerial string    `json:"authorized_serial"`
	UpdatedAt        time.Time `json:"updated_at"`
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

// Settings are global client settings. UpdatedAt stamps the last change so
// LAN sync can pick the newer side (spec §6.5); zero loses to any real time.
type Settings struct {
	DefaultProfile string    `json:"default_profile"`
	DownloadDir    string    `json:"download_dir"`
	Theme          string    `json:"theme"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

// Data is the vault body.
type Data struct {
	Profiles []Profile    `json:"profiles"`
	Sessions []SessionRec `json:"sessions"`
	Settings Settings     `json:"settings"`
}
