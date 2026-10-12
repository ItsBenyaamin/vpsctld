# vpscontroller

Emergency access for a VPS when SSH is broken, blocked, or censored.

`vpsctld` runs on the VPS; `vpsctl` runs on your computer. Six protocols
(tcp/ws/grpc/wsn/http over one TCP mux + one UDP socket) all listen at once;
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
# On the VPS. --host is the domain in the server cert (may be blank for
# IP-only); --ip is the public address clients dial directly. Clients
# prefer the domain only with --reverse-proxy, else the IP, and fall
# back to the other automatically. Use -i to be walked through every
# setting, or --gen-passphrase for a printed 120-bit suggestion (min 16).
sudo bin/vpsctld init --host your.domain --ip 203.0.113.7 --reverse-proxy \
  --port 443 --gen-passphrase
```

The cert's SAN carries **both** addresses, so a client can dial either
one and validate the same cert. Two dial rules share one port number:
the daemon binds `--port` (default 443) and clients dial that port on
the `--ip` — with `--reverse-proxy` the **domain** dials 443 instead,
the proxy's standard port. To change the advertised address later,
run `vpsctld renew --host/--ip` (updates the config, then re-signs) and
re-emit the bootstrap file with `vpsctld enroll-file`.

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
# prompts: connection passphrase → device name →
#          dial address (only if both domain + IP) → vault password ×2
```

Wrong fingerprint or wrong passphrase writes nothing. If the enroll file
carries both a domain and an IP, setup asks which one to dial before
connecting (a domain that isn't wired up yet resolves elsewhere and fails
as a cert identity error — pass `--connect ip` to skip the question). The
choice covers setup only; daily use keeps the default order, `--connect`,
or the TUI toggle. The `enrolling via:` line shows the real port per
address: the IP — and both addresses without `--reverse-proxy` — dial
`init --port` (default 443), a reverse-proxied domain dials 443.

Enrollment is bounded: setup prints `contacting <addr>:<port>…` and gives
up after 15 s, naming the address that actually failed (`cannot reach
server at … (timed out after 15s)`; a server that accepts the connection
but stalls gets `enrollment timed out — the server accepted the
connection but never finished it`). No fallback runs after the deadline.
When the domain's TLS identity fails — it sits behind a TLS-terminating
proxy like Cloudflare — setup (and every later session) automatically
falls back to **wsn**, a Noise-encrypted WebSocket that needs no TLS on
the path (see below). The vault lands at `~/.config/vpsctl/vault.vpv` (0600).

### 3. Use

```sh
vpsctl                    # TUI (vault unlock → profiles, sessions, files, sync)
vpsctl run --profile laptop 'uptime'
vpsctl shell --profile laptop
vpsctl put  --profile laptop ./backup.tar.gz /root/backup.tar.gz
vpsctl get  --profile laptop /var/log/syslog ./syslog
```

Auto-failover is automatic (`tcp → ws → grpc → wsn → http → udp`); pin
with `--protocol tcp|ws|grpc|wsn|http|udp` if needed. A second concurrent
session gets `server busy — another session is active` (exit 2).

`run` executes everything after `--` as ONE remote `/bin/bash -c` string:
argument boundaries from your shell are not transported, so
`vpsctl run -- echo "a b"` runs `echo a b` remotely and shell constructs you
write locally (`;`, pipes, globs) go through verbatim — quote deliberately.

### 4. Day-2 ops

```sh
sudo vpsctld revoke --name laptop   # kill a device at its next connection (no restart)
sudo vpsctld renew                  # re-sign the server cert (clients: vpsctl renew before expiry)
sudo vpsctld enroll-file            # re-emit client.enroll
vpsctl renew                        # refresh this device's cert before expiry
vpsctl sync serve                   # confirm, then print a pairing code + LAN address
vpsctl sync join <ip:port>          # merge from another machine
```

`sync serve` sends the ENTIRE vault — including each profile's private device
tls/noise keys and the connection passphrase — to whoever presents the pairing
code within the 5-minute window, so it asks for an explicit confirmation and
says so first. Treat a leaked pairing code as a full compromise of every
enrolled device.

### 5. Teardown

```sh
sudo vpsctld stop        # disable the unit + kill any foreground daemon
sudo vpsctld purge       # stop, then delete the unit + /etc/vpsctld (confirms)
sudo vpsctld uninstall   # purge, plus delete the vpsctld binary (confirms)
vpsctl purge             # delete the local vault (confirms, prints the path)
```

## Nginx (you keep 443/80)

Direct (no nginx): `init` defaults — app binds `0.0.0.0:443` TCP + UDP,
and that is what clients dial on both addresses.

Behind nginx (stateless SNI router, **zero keys in nginx**): keep 443
for nginx and give the app its own port. The reverse-proxied domain
dials 443 through nginx; `--ip` dials the app port directly, so open
that port in the firewall — or pass `--bind 127.0.0.1` to make nginx
the only door (the direct-IP fallback then goes dark):

```sh
sudo bin/vpsctld init --host edge.example.com --ip 203.0.113.7 \
  --reverse-proxy --port 8443 --udp-port 443 --gen-passphrase
```

```nginx
# stream block — SNI passthrough, no TLS termination
stream {
  map $ssl_preread_server_name $vpsctl_upstream {
    edge.example.com  127.0.0.1:8443;   # our app (TLS branch)
    ""                127.0.0.1:8443;   # no SNI: stray raw-IP probes
    default           127.0.0.1:8444;   # your existing website
  }
  server { listen 443; ssl_preread on; proxy_pass $vpsctl_upstream; }
}
# optional: cleartext wsn fallback on port 80 — the only door when the
# app port is loopback-bound (needs the upgrade headers from the next
# section)
server {
  listen 80;
  location /ws {
    proxy_pass http://127.0.0.1:8443;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 1h;
  }
}
```

UDP binds all-interfaces directly (`--udp-port 443`) — never through
nginx. Clients still dial `443/udp`; the enrollment file advertises it.

Behind nginx the mux accepts **PROXY v2 only from loopback** for real
client IPs in throttling/logging (add `proxy_protocol on;` +
`proxy_protocol_address on;` to the stream server if you want real IPs;
otherwise the app falls back to the socket IP). Forwarded headers are
never trusted.

## TLS-terminating proxies (Cloudflare, nginx `proxy_pass`)

If the proxy **terminates TLS** (orange-cloud, `location … proxy_pass`) it
cannot forward the raw TLS bytes our TLS transports authenticate against —
cert identity fails and tcp/ws/grpc give up. **wsn** is the escape hatch:
Noise IK end-to-end inside a cleartext `WebSocket` on the app port (and on
port 80 for domains), so the proxy is a dumb byte pipe with no key and no
identity power.
Clients reach it automatically: an identity failure *on the domain* (never
the IP) is no longer terminal — the failover walk continues to wsn/http.

- **Cloudflare (orange-cloud):** set SSL mode **Full (strict)** with a
  real cert on the origin (nginx + Let's Encrypt, `--bind 127.0.0.1`
  behind it). Everything tunnels through wsn; full shell included.
  Grey-cloud (SNI passthrough) or `--connect ip` keeps the TLS and UDP
  transports too.
- **nginx terminating (`http` block):** forward the wsn upgrade explicitly:

```nginx
location /ws {                      # wsn — Noise inside cleartext ws
  proxy_pass http://127.0.0.1:8443;
  proxy_http_version 1.1;
  proxy_set_header Upgrade $http_upgrade;
  proxy_set_header Connection "upgrade";
  proxy_read_timeout 1h;            # shells outlive 60s
}
```

The one-shot **http** transport and the direct-IP dial both reach the app
port directly — with `--bind 127.0.0.1` those two paths go dark, and wsn
is the only way through.

No new ports or flags: wsn shares the app port, and `init` needs nothing
extra — the client discovers it on its own.

## Codegen

The gRPC tunnel service is generated from `internal/server/tunnel.proto`:

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
protoc --go_out=. --go_opt=module=vpscontroller \
       --go-grpc_out=. --go-grpc_opt=module=vpscontroller internal/server/tunnel.proto
```

Generated code is committed.
