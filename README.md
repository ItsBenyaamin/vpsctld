# vpscontroller

Emergency access for a VPS when SSH is broken, blocked, or censored.

`vpsctld` runs on the VPS; `vpsctl` runs on your computer. Five protocols
(tcp/ws/grpc/http over one TCP mux + one UDP socket) all listen at once;
the client auto-fails over. Exactly one session at a time, server-wide.
Enrollment bypasses the cap so a device can always be provisioned.

## Build

```sh
make build    # → bin/vpsctld, bin/vpsctl
```

## Test

```sh
make test     # go test -race ./...
make e2e      # builds both binaries, spawns vpsctld, drives vpsctl end-to-end
golangci-lint run
govulncheck ./...
```

## Quickstart

### 1. Server (once)

```sh
# On the VPS. --host is what clients dial (domain or raw IP).
# Use --gen-passphrase for a printed 120-bit suggestion (min 16 chars).
sudo bin/vpsctld init --host your.domain.or.ip --port 443 --gen-passphrase
```

`init` writes `/etc/vpsctld/` (0700/0600), prints the CA + Noise
**SHA-256 fingerprints**, and emits a public `client.enroll` bootstrap
file. Copy the fingerprints somewhere safe (chat, phone) — you'll verify
them on the client.

Start the daemon (or use `vpsctld install` for a hardened systemd unit):

```sh
sudo bin/vpsctld server --data-dir /etc/vpsctld
```

### 2. Client (once per device)

Copy `client.enroll` to your machine (any channel — it's public, but
**verify the fingerprints** against what `init` printed):

```sh
bin/vpsctl setup --enroll client.enroll --fingerprint <ca-fingerprint>
# prompts: connection passphrase → device name → vault password ×2
```

Wrong fingerprint or wrong passphrase writes nothing.

### 3. Use

```sh
vpsctl                    # TUI (vault unlock → profiles, sessions, files, sync)
vpsctl run --profile laptop 'uptime'
vpsctl shell --profile laptop
vpsctl put  --profile laptop ./backup.tar.gz /root/backup.tar.gz
vpsctl get  --profile laptop /var/log/syslog ./syslog
```

Auto-failover is automatic; pin with `--protocol tcp|ws|grpc|http|udp`
if needed. A second concurrent session gets
`server busy — another session is active` (exit 2).

### 4. Day-2 ops

```sh
sudo vpsctld revoke --name laptop   # kill a device at its next connection (no restart)
sudo vpsctld renew                  # re-sign the server cert (clients: vpsctl renew before expiry)
sudo vpsctld enroll-file            # re-emit client.enroll
vpsctl renew                        # refresh this device's cert before expiry
vpsctl sync serve                   # print a pairing code + LAN address
vpsctl sync join <ip:port>          # merge from another machine
```

## Nginx (you keep 443/80)

Direct (no nginx): `init` defaults — app binds `0.0.0.0:443` TCP + UDP.

Behind nginx (stateless SNI router, **zero keys in nginx**):

```sh
sudo bin/vpsctld init --host edge.example.com --port 443 \
  --bind 127.0.0.1 --listen-port 8443 --udp-port 443 --gen-passphrase
```

```nginx
# stream block — SNI passthrough, no TLS termination
stream {
  map $ssl_preread_server_name $vpsctl_upstream {
    edge.example.com  127.0.0.1:8443;   # our app (TLS branch)
    ""                127.0.0.1:8443;   # no SNI: raw-IP TLS + cleartext http shots
    default           127.0.0.1:8444;   # your existing website
  }
  server { listen 443; ssl_preread on; proxy_pass $vpsctl_upstream; }
}
# optional: cleartext http shot via port 80
server { listen 80; location / { proxy_pass http://127.0.0.1:8443; } }
```

UDP binds all-interfaces directly (`--udp-port 443`) — never through
nginx. Clients still dial `443`; the enrollment file advertises it.

Behind nginx the mux accepts **PROXY v2 only from loopback** for real
client IPs in throttling/logging (add `proxy_protocol on;` +
`proxy_protocol_address on;` to the stream server if you want real IPs;
otherwise the app falls back to the socket IP). Forwarded headers are
never trusted.

## Codegen

The gRPC tunnel service is generated from `internal/server/tunnel.proto`:

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
protoc --go_out=. --go_opt=module=vpscontroller \
       --go-grpc_out=. --go-grpc_opt=module=vpscontroller internal/server/tunnel.proto
```

Generated code is committed.
