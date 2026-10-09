package config

// unitSpec54 is the exact systemd unit from spec §5.4. Deliberately absent:
// ProtectSystem / filesystem / syscall restrictions — they would break
// decision A (unconstrained root: put/get anywhere, run arbitrary programs).
// Pre-auth surface is bounded by ordering + caps instead (§5.9).
const unitSpec54 = `[Unit]
Description=VPS Emergency Access Daemon
After=network-online.target

[Service]
ExecStart=/usr/local/bin/vpsctld server
Restart=always
RestartSec=2
User=root
NoNewPrivileges=yes
PrivateTmp=yes
LimitCORE=0
LimitNOFILE=4096
TasksMax=256

[Install]
WantedBy=multi-user.target
`

// WriteUnit writes the systemd unit at path (0644).
func WriteUnit(path string) error {
	return writeFileAtomic(path, []byte(unitSpec54), 0o644)
}
