# vpscontroller

Emergency access to a VPS when SSH is broken, blocked, or filtered.

`vpsctld` runs on the VPS. `vpsctl` runs on your laptop. They speak five
protocols over **one TCP port** — raw TCP, WebSocket, gRPC, a Noise-encrypted
WebSocket (`wsn`), and a one-shot HTTP request — and the client walks that
list until one gets through. Exactly one shell/command session can be active
server-wide; enrollment is the one operation that bypasses that cap.

```
laptop: vpsctl ── tcp/ws/grpc/wsn/http ──▶ VPS: vpsctld ──▶ /bin/bash
```

If you only read one section, read
[Two addresses, one port](#5-two-addresses-one-port). It explains the only
thing about the setup that is not obvious.

## 1. Build

On your machine:

```sh
make build                    # → bin/vpsctl and bin/vpsctld
```

If you are on macOS/ARM and the VPS is x86-64 Linux, cross-compile the server:

```sh
GOOS=linux GOARCH=amd64 go build -o bin/vpsctld-linux ./cmd/vpsctld
```

## 2. Install the server

You need root on the VPS and one reachable TCP port. Port 443 is ideal
because it survives most networks; any port works if your provider allows it.

```sh
scp bin/vpsctld-linux root@your-vps:/usr/local/bin/vpsctld
ssh root@your-vps 'chmod 755 /usr/local/bin/vpsctld'
```

`vpsctld install` writes a systemd unit whose `ExecStart` is
`/usr/local/bin/vpsctld server`, so keep the binary at that path (or edit the
unit). Now initialize — **before** starting the daemon:

```sh
sudo vpsctld init \
  --host edge.example.com \
  --ip 203.0.113.7 \
  --gen-passphrase
```

| Flag | Meaning |
|---|---|
| `--host` | Domain placed in the server certificate (DNS SAN). May be omitted for an IP-only server. |
| `--ip` | Public IP placed in the same certificate (IP SAN). May be omitted for a domain-only server. |
| `--port` | The port the daemon binds. Default `443`. Also the port clients dial on the IP. |
| `--bind` | Bind address. Default `0.0.0.0`. Use `127.0.0.1` only when a local proxy is the sole entrance. |
| `--reverse-proxy` | Dial metadata for clients: "the domain lives behind a proxy on 443". See section 5. |
| `--ws-path` | WebSocket upgrade path. Default `/ws`. Must match the path your proxy forwards. |
| `--max-sessions` | Concurrent authenticated sessions server-wide. Default `1`. |
| `--max-connections` | Concurrent pre-auth connections server-wide. Default `128`. |
| `--max-connections-per-ip` | Concurrent pre-auth connections per non-loopback IP. Default `4` (loopback shares one bucket). |
| `--max-handshakes` | Concurrent connections inside classification/handshake. Default `16`. |
| `--protocol` | Single transport to listen on (`tcp\|ws\|grpc\|wsn\|http`); empty or `all` (the default) listens on all five and enrolled clients auto-ladder. A named protocol is stored in the server config and the enrollment file: the server accepts ONLY that transport and enrolled clients pin strictly to it (a per-invocation client `--protocol` overrides it for one run). Change it later with `vpsctld config --protocol …` (`all` clears the pin). |
| `--gen-passphrase` | Generate and print a 24-character connection passphrase once (otherwise `init` prompts for one; minimum 16 characters). |
| `--interactive` / `-i` | Interactive: prompt for every setting instead of flags. |
| `--data-dir` | Data directory. Default `/etc/vpsctld`. Most other `vpsctld` commands accept it too. |
| `--force` | Overwrite an existing install. Without it, `init` refuses to re-initialize an existing data directory. |
| `--out` | Enrollment file path. Default `<data-dir>/client.enroll`. |
| `--hardened` | Enable hardened AEAD framing for clients that support it. On an existing install use `vpsctld config --hardened` (or `--no-hardened` to disable); changes apply after a restart. |

> **Migration note:** configs written by older builds contain
> `default_protocol: "tcp"`, which now literally means **tcp-only**
> listening (older builds listened on all five regardless and only pinned
> the client). To restore all-five listening on an upgraded install, run
> `sudo vpsctld config --protocol all` (restart the daemon, then
> redistribute the regenerated enrollment file).

`init` creates `/etc/vpsctld/` (0700, files 0600) and prints:

- the **connection passphrase** (store it now; it is not shown again),
- the CA and Noise **SHA-256 fingerprints**,
- the path to the encrypted `client.enroll` file.

The fingerprints prove the enroll file really came from your server; the
pinned CA and Noise static inside it then authenticate every connection.
Save the fingerprints somewhere other than the VPS (phone, chat, password
manager). The enroll file is encrypted with the connection passphrase, so it
is safe to move through any channel — just keep the passphrase off that
channel.

In this direct setup the daemon owns port 443. If nginx or Cloudflare
already owns 443, read section 6 first and re-run `init` with `--port` and
`--reverse-proxy`; then open that app port for direct-IP dialing. Port `80`
is optional and only needed for the `wsn` fallback through a plain-HTTP
proxy.

Start it:

```sh
sudo vpsctld install         # write/enable/start the systemd unit
# or run in the foreground:
sudo vpsctld server
```

Once your devices are enrolled, close the enrollment window:

```sh
sudo vpsctld enrollment closed
```

Reopen it temporarily with `vpsctld enrollment open` when adding another
device. `vpsctld enrollment` with no argument shows the current state.

## 3. Enroll a client

Copy `client.enroll` off the VPS by any channel (it is encrypted with the
connection passphrase — but do not send the passphrase over that same
channel), then verify it against the fingerprints you saved:

```sh
vpsctl setup --enroll ./client.enroll --fingerprint <ca-sha256> --noise-fingerprint <noise-sha256>
```

`--fingerprint` (the CA SHA-256) and `--noise-fingerprint` (the Noise key
SHA-256) are given together and assert both fingerprints, so nothing is
prompted for verification.

`setup` asks for the connection passphrase first — it decrypts the enrollment
file *and* authenticates the enrollment, so it is asked once. A wrong
passphrase fails locally before any connection. Then it prints both
fingerprints and the address it is about to dial, and prompts, in order:

1. connection passphrase (from `init`; decrypts the enrollment file),
2. domain or IP (only when both are present),
3. device name — this becomes the profile name,
4. vault password, twice (the local vault is created here).

The vault lives in your user config directory — `~/.config/vpsctl/vault.vpv`
on Linux, `~/Library/Application Support/vpsctl/vault.vpv` on macOS — mode
0600. To enroll a second
device into the same vault, add `--add` (and pick a different device name).
The server's enrollment window must be open:

```sh
vpsctl setup --add --enroll ./client.enroll --fingerprint <ca-sha256> --noise-fingerprint <noise-sha256>
```

Each enrollment leg has its own 15-second bound (TLS, then a `wsn` fallback on a
domain identity failure), so the total can approach 30 seconds; once a leg's
deadline expires the walk stops. If it times out, the error names the address
that failed. Enrollment and renew certificates are capped at 64 KiB. A wrong
fingerprint or passphrase writes nothing.

## 4. Connect

```sh
vpsctl                                  # full-screen TUI
vpsctl shell --profile laptop
vpsctl run --profile laptop -- 'uptime'
vpsctl put --profile laptop ./backup.tar.gz /root/backup.tar.gz
vpsctl get --profile laptop /var/log/syslog ./syslog
```

- `--profile` defaults to the first enrolled profile.
- `--connect domain|ip` prefers one address for this invocation.
- `--protocol tcp|ws|grpc|wsn|http` pins one transport for this invocation
  only, overriding the profile's enroll-mandated protocol; it disables the
  normal protocol walk (with one exception: a CLI-pinned `ws`/`grpc` on a
  proxied domain may still continue as `wsn` after a proxy rejection — an
  enroll-mandated pin is strict and never takes that appendix). Without the
  flag, an enroll-mandated protocol (from `vpsctld init --protocol`) is the
  only transport used; profiles without one auto-failover.
- `run` joins everything after `--` into **one** remote `/bin/bash -c`
  string. Your shell's argument boundaries are not preserved: local quotes
  and pipes are sent verbatim. Quote deliberately.
- `put`/`get` verify SHA-256 on both ends; an interrupted upload resumes
  from `.part`.
- `put --zip <folder>` packs a local folder into one archive, sends it once,
  and extracts it on the server (under the folder's own name when the
  destination is an existing directory). If the target folder already
  exists, the upload is refused before any bytes are sent unless
  `--zip-mode merge` (keep existing extras) or `--zip-mode replace` (swap
  the whole folder) is passed; the default is `--zip-mode refuse`.

Shell/run output is shown live only and is never stored — there is no
session history. In the TUI, `Esc` leaves a session immediately, without
prompting.

### Saved commands

The TUI can store command templates (sidebar **Commands**, digit `3`), global
or pinned to one profile. `{name}` marks an argument — one prompt per unique
name, in first-appearance order — and `{{`/`}}` are literal braces. Values
are shell-single-quoted, so spaces, quotes, `$()`, and globs stay literal.

Inside an open **Run** or **Shell** session, `Ctrl+P` opens a picker of the
commands for the current profile. In a live shell the picker is drawn by the
client on the real terminal; it is meant for use at the shell prompt, since
remote output is hidden while it is open. `Ctrl+P` is always captured by the
client in a TUI shell session (the CLI `vpsctl shell` leaves it untouched).

A handed-over shell is a plain remote terminal: `Ctrl+C`, `Esc`, and `q` all
go to the remote. The one local key is `Ctrl+]` — it detaches, closes the
connection, and returns to the TUI (the server hangs up the remote shell,
exactly like closing an ssh connection). Use it if a remote program stops
reading its input and the session looks frozen.

If the link *itself* dies — a blackholed flow, a NAT that forgot the
4-tuple, a proxy that stopped forwarding — that is not a detach. The client
pings every 2 s and gives up on a link after 8 s of silence, then
reconnects; the daemon parks the PTY for up to 2 minutes, buffering output
up to 256 KiB (oldest dropped beyond that), so the same shell reattaches with
the output produced while nobody was listening and whatever was running
keeps running. Only `Ctrl+]`, an `exit`, or the
2-minute grace window actually ends the remote shell.

The Commands page itself has a search: `/` filters the list as you type,
`t/<text>` matches titles only, `c/<text>` commands only, anything else both.
Enter keeps the filter, Esc clears it and returns to the full list.

In the TUI Files page, downloads use `Get`; folder download is unsupported,
and Esc/quit cancels transfers.

Exit codes are stable: `1` other errors, `2` unreachable or busy, `3`
authentication/identity, `4` file too large, `5` command ran but the
connection dropped, `130` interrupted.

## 5. Two addresses, one port

A profile stores two addresses: the domain (`--host`) and the public IP
(`--ip`). Both are SANs in the same certificate, so either can be dialed and
validated. They differ in which port the client uses.

Without `--reverse-proxy` (direct mode):

- the daemon owns `--port` (default 443),
- the domain and the IP both dial `--port`,
- the client prefers the **IP** by default.

With `--reverse-proxy`:

- the daemon still binds `--port`, but the **domain** dials `443`, because
  a proxy in front owns 443,
- the **IP** still dials `--port` directly,
- the client prefers the **domain**,
- raw `tcp` is skipped on the domain when an IP fallback exists, because an
  HTTP(S) proxy cannot carry a raw TCP stream,
- the domain walk tries **`wsn` first**: whatever terminates TLS in front
  (a deliberate nginx/Cloudflare front, or anyone holding a
  publicly-trusted certificate for the domain) can read the TLS-carried
  `ws`/`grpc` sessions, but `wsn`'s Noise handshake authenticates the
  server key end-to-end — the front only relays opaque frames. The TLS
  transports remain as fallbacks behind it.

That is all `--reverse-proxy` does. It changes the client's dial plan; it
does not configure nginx, terminate TLS, or alter what the server accepts.
The daemon listens on all five transports on its one port unless a single
protocol was pinned with `init --protocol` / `config --protocol`, in which
case it accepts only that transport.

The other behavior worth knowing: if the domain's TLS identity fails
(because a proxy terminated TLS, or DNS points somewhere else), the client
falls back to `wsn` on the domain. An identity failure on the IP is
terminal, because there is no proxy in that path to explain it.

### When the network stalls on the app port

Some ISPs and corporate middleboxes throttle or silently drop a long-lived
TLS stream on a non-standard port (the classic symptom: a small command
works, but an upload freezes around 16–64 KiB). The same server reached as
ordinary HTTPS on 443 usually carries it fine.

`--dial-host` is the escape hatch. It points the client at an exact address
while the TLS identity stays the enrolled domain:

```sh
vpsctl put --profile laptop --dial-host 203.0.113.7 ./big.tar.gz /root/
vpsctl set --profile laptop --dial-host 203.0.113.7   # persist it
```

What it changes: the dial address, and the port becomes `443` (the
proxy/origin door) regardless of `--port`. What it does not change: SNI and
certificate verification remain the profile's `--host`, against the pinned
CA — so a man-in-the-middle at that address still fails.

The address may be an IP literal or any hostname. Passing a hostname is
effectively a per-profile DNS override (dial `vps.internal` while the cert
says `vps.example.com`).

`vpsctl setup --dial-host` does the same during enrollment, and the TUI
Settings → Profile → *Dial host* field edits the stored value.

A pasted URL is reduced to its host at input (`https://203.0.113.7/x` →
`203.0.113.7`), in `setup`, `set`, and the TUI field. A value already stored
in the vault is **not** reinterpreted: commands refuse it with the profile
name and the fix, because guessing what a bad pin meant could silently
redirect a connection. To recover:

```sh
vpsctl set --profile laptop --clear-dial-host          # dial the domain/IP again
vpsctl set --profile laptop --dial-host 203.0.113.7    # or replace it
```

`--connect domain|ip` also ignores a stored pin for one invocation.

## 6. Putting nginx in front

### Direct (no proxy)

Simplest setup: no nginx involved, the daemon binds `0.0.0.0:443`, clients
dial 443 on both addresses. Do not pass `--reverse-proxy`; do not bind to
loopback.

### Keep your website on 443 (SNI passthrough)

Use this when nginx already owns 443 and you want to keep serving a site.
nginx `stream` reads the SNI from the TLS ClientHello and forwards the
**raw TLS bytes** to the right backend. It holds no private keys and cannot
read the traffic — this is routing, not termination.

Two constraints:

1. Only one process can bind 443, so the website's `http` listener moves to
   a loopback port and the `stream` server takes 443.
2. One SNI name can only route to one backend. If the website is
   `example.com`, vpsctld needs its own name — here `vps.example.com`.
   Give that name a DNS record, then initialize with it (clients must
   re-enroll, because it becomes the certificate identity):

```sh
sudo vpsctld init --host vps.example.com --ip 203.0.113.7 \
  --reverse-proxy --port 19996 --gen-passphrase
```

Move the existing site off 443 (same `root`, same certificate):

```nginx
http {
  server {
    listen 127.0.0.1:8444 ssl;
    server_name example.com www.example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    root /var/www/website/;
  }
}
```

Then route by SNI at layer 4:

```nginx
# top level, next to http {}
stream {
  map $ssl_preread_server_name $vpsctl_upstream {
    vps.example.com  127.0.0.1:19996;   # vpsctld (raw TLS)
    ""               127.0.0.1:19996;   # no SNI: true no-SNI probes
    default          127.0.0.1:8444;    # the website
  }

  server {
    listen 443;
    ssl_preread on;
    proxy_pass $vpsctl_upstream;
  }
}
```

- `ssl_preread on` peeks at SNI without decrypting.
- `vps.example.com` must match `init --host` and DNS.
- The empty-SNI entry catches true no-SNI probes. Every leg sends the domain
  SNI when an enrolled domain exists, even when dialing the IP; IP-only
  profiles send no SNI.
- `default` covers every other hostname; it must point at a live TLS
  listener, not a directory.
- Static files still need a process that listens: the nginx `http` server
  above reading `root`. No app server or database is involved.

Open `19996` if clients should fall back to the IP, or bind the daemon to
loopback (`--bind 127.0.0.1`) to make nginx the only door — the direct-IP
path then goes dark.

If you would rather keep vpsctld on the apex, move the website to
`www.example.com` and swap the map: `example.com` → `127.0.0.1:19996`,
`www.example.com` → `127.0.0.1:8444`. The apex can only point at one
backend.

Optional `wsn` fallback on port 80 (cleartext WebSocket). This is useful
when the app port is loopback-bound and a TLS-terminating front is in play.
Cleartext carriages are disabled by default; the client only tries them when
invoked with `--allow-cleartext`:

```nginx
server {
  listen 80;
  server_name vps.example.com;
  location /ws {                     # must match --ws-path
    proxy_pass http://127.0.0.1:19996;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 1h;           # shells outlive the 60s default
  }
}
```

If you change the path, change it everywhere: `vpsctld config --ws-path /new`,
restart, redistribute `client.enroll`, and update each profile with
`vpsctl set --profile laptop --ws-path /new` (or re-run `setup --add`).

The daemon accepts HAProxy **PROXY v2** headers only from loopback on a
`--reverse-proxy` server, to recover real client IPs for logging/throttling. Add `proxy_protocol on;`
and `proxy_protocol_address on;` to the stream server if you want that;
otherwise the socket IP is used. Forwarded HTTP headers are never trusted.

## 7. TLS-terminating proxies (Cloudflare, nginx `proxy_pass`)

If the proxy terminates TLS, it cannot forward the raw TLS bytes that
`tcp`/`ws`/`grpc` authenticate against, so those transports fail identity
checks. `wsn` is the escape hatch: Noise IK runs end-to-end **inside** an
ordinary WebSocket, so the proxy is a dumb byte pipe and has no key or
identity power.

Clients discover this automatically. The `wsn` ladder is: a proxied domain
tries `wss` on 443 only; a direct domain tries 443 then the app port; a bare
IP tries the app port. Cleartext `ws` on port 80 or the app port is appended
only with `--allow-cleartext`. An identity failure on the
domain continues the walk; an identity failure on the IP stops it.

- **Cloudflare (orange cloud):** set SSL mode **Full (strict)** with a real
  certificate on the origin (nginx + Let's Encrypt, daemon on
  `--bind 127.0.0.1`). Shell and file transfer work through `wsn`.
  Grey-cloud (DNS only) keeps SNI passthrough and the TLS transports.
- **nginx terminating:** forward the upgrade explicitly with the `location
  /ws` block above, and use the upgrade-gated recipe so a plain
  probe never reaches the daemon.

With `--bind 127.0.0.1`, the one-shot `http` transport and the direct-IP
path both go dark; `wsn` through the proxy is the remaining entrance. That
is usually what you want behind Cloudflare.

## 8. Day-2

```sh
sudo vpsctld enroll-file              # regenerate the encrypted client.enroll
                                      # (prompts for the connection passphrase)
sudo vpsctld renew                    # re-sign the server cert
sudo vpsctld renew --host new.example.com --ip 203.0.113.9
                                     # change advertised addresses, re-sign,
                                     # then enroll-file and redistribute
sudo vpsctld revoke --name laptop     # effective on that device's next connection
sudo vpsctld enrollment open|closed   # enrollment window
sudo vpsctld config --ws-path /new    # restart, then redistribute enroll
sudo vpsctld config --protocol wsn    # listen on wsn only (restart + redistribute)
sudo vpsctld config --protocol all    # listen on all five again (clears the pin)
sudo vpsctld config --max-sessions 2  # limits apply after restart
sudo vpsctld stop                     # disable the unit, kill foreground daemon
sudo vpsctld purge                    # stop + delete unit and /etc/vpsctld (confirms)
sudo vpsctld uninstall                # purge + delete the binary (confirms)
```

Server certificates last one year. Client certificates do too:

```sh
vpsctl renew --profile laptop
```

Vault operations:

```sh
vpsctl export backup.vpx     # encrypted bundle; asks for an export passphrase
vpsctl import backup.vpx     # asks for that passphrase; may replace the vault
vpsctl passwd                # change the local vault password
vpsctl sync serve            # show LAN addresses, confirm, then print a pairing code
vpsctl sync join <ip:port>   # review the diff, then merge
vpsctl purge                 # delete the local vault (confirms, prints the path)
```

The `sync join` diff calls out security-critical field changes (profile
host/IP/port, keys, passphrase/salt, and settings such as DoH/ECH) with
`WARNING` lines — review them before merging.

`sync serve` sends the **entire vault** — every profile's device TLS key,
Noise static, and the connection passphrase — to whoever presents the pairing
code within five minutes. It asks for confirmation and says so first. Treat
a leaked pairing code as full compromise of every enrolled device.

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `server busy — another session is active` (exit 2) | One session at a time. Wait, or let the other session idle out (10 min). A hard-killed client can hold the slot until the idle timer; a dropped shell link is detected and parked within 10 s. |
| Shell looks frozen / keys do nothing | A remote program stopped reading its input. Press `Ctrl+]` to detach (the only local key while the terminal is handed over); if it still does not return, the client notices the dead link within 8 s and reconnects, reattaching the same shell. |
| `enrollment closed` | `sudo vpsctld enrollment open`, enroll, then close it again. |
| `cannot reach server at … (timed out after 15s)` | Firewall, wrong port, or the daemon is down. Check `systemctl status vpsctld` and the open ports. |
| Identity/certificate error on the domain, IP works | The domain is behind a TLS-terminating proxy or points elsewhere. Use `--connect ip`, or let it fall back to `wsn`. |
| Identity error on the IP | Wrong `--ip` in the cert or a MITM. Re-check `vpsctld enroll-file` and the fingerprints. |
| `setup` prompts for domain vs IP | Intended when both are enrolled. Pass `--connect domain` or `--connect ip` to skip. |
| Commands hang, shell is slow | Raw `tcp` may be filtered. Try `--protocol ws` or `--protocol wsn`. |
| `cleartext WebSocket attempts are disabled by default` | The profile has no working TLS carriage. Put a TLS front in front of the daemon, or pass `--allow-cleartext` for a legacy `ws://` deployment. |
| Browser TLS path fails but the old path worked | `--tls-profile native --ech off` restores the pre-hardening hello and skips the ECH fetch for that invocation (address resolution still uses DoH unless `--dns system` is passed). |

## 10. Security model (short)

- The vault is encrypted at rest; the connection passphrase and private keys
  never leave it in cleartext.
- The enrollment file is encrypted at rest with the connection passphrase.
  Trust comes from the AEAD tag, the CA/Noise fingerprints, and the
  connection passphrase.
- Device certificates are pinned. A revoked device is rejected at its next
  connection without restarting the daemon.
- Pre-auth connections and handshakes are capped, and there is one session
  slot by default. All four limits are configurable with `init --max-*` or
  `config --max-*`; changes take effect after a daemon restart.
- Pre-auth HTTP requests are capped by a separate semaphore (4 concurrent;
  excess gets `503` with no budget burn).
- Phase timeouts are bounded: the server's one-shot body read resets on a
  30 s idle deadline, the client's HTTP transport waits 30 s per attempt for
  the first byte, and `sync join` allows 60 s idle after an absolute handshake
  deadline.
- Nothing listens on UDP. Only the single configured TCP port is opened.
- A reverse proxy can terminate TLS, but `wsn` keeps identity end-to-end;
  the proxy never holds a key that can impersonate the server.

### Hardened framing (`--hardened`)

On a path where something inspects or throttles the connection, the plain
frame stream is the most recognizable part of a session. `--hardened` adds a
second, authenticated layer inside the existing tunnel: every frame after the
Ack is sealed with ChaCha20-Poly1305, carries a random-length pad that is
stripped before parsing, and is spaced by a token-bucket pacer. Keys come
from the transport's own channel binding (the Noise handshake hash on
`tcp`/`wsn`, a TLS exporter otherwise),
so nothing new is exchanged on the wire.

```sh
sudo vpsctld init --hardened ...        # fresh install
sudo vpsctld config --hardened          # existing install; restart to apply
sudo vpsctld config --no-hardened       # back to the legacy wire
```

It is negotiated, not required: the server advertises `hf1` in its `Ack`, and
a client only switches when it sees that cap. An older client, or a transport
that cannot supply a channel binding (`ws`/`grpc`), keeps the legacy framing —
so turning it on never locks out a device you have not updated, and rolling it
back needs no client change. The throughput cost is one AEAD pass plus a cap
of 8 MiB/s pacing.

To confirm from the client that a session really upgraded, set
`VPSCTL_DEBUG=1`; the client prints `hardened framing hf1 active` on stderr
once the switch is live. With hardening off, or on `ws`/`grpc`, the line is
absent.

### 10.1 Browser-grade transport hardening

`vpsctl`'s WebSocket sessions can present themselves as ordinary browser
traffic. The defaults are already hardened. Transport flags are per-invocation
escape hatches; the DNS/DoH choices have defaults but are stored in the vault
(Settings → DNS / DoH) and can be overridden per run:

| Flag | Values | Default | Meaning |
|---|---|---|---|
| `--tls-profile` | `auto`, `native`, `browser` | `auto` | `auto` uses a Chrome-shaped uTLS ClientHello on named `wss` legs and the standard library on IP literals; `native` restores the old hello; `browser` forces uTLS wherever a DNS identity exists. |
| `--ech` | `auto`, `on`, `off` | vault, else `auto` | `auto` offers Encrypted Client Hello when the zone's HTTPS RR publishes it and falls back silently; `on` requires it; `off` disables the ECH lookup. |
| `--dns` | `auto`, `doh`, `system` | vault, else `auto` | `auto` queries DoH first and falls back to the operating system resolver when the DoH transport fails; `doh` never falls back; `system` skips DoH (and ECH). |
| `--doh-url` | URL | vault, else `https://8.8.8.8/dns-query` | DoH endpoint. Must be `https`. |
| `--doh-server-name` | host | `8.8.8.8` (built-in endpoint); URL host for custom endpoints | TLS SNI / certificate identity for the DoH endpoint. |
| `--doh-host` | host | `dns.google` (built-in endpoint); URL host for custom endpoints | HTTP `Host` header; the default endpoint uses `dns.google` with the `8.8.8.8` IP. |
| `--doh-bootstrap` | `host[:port]` | `8.8.8.8:443` (built-in endpoint); URL host for custom endpoints | Address to dial without a DNS lookup — the fix when the system resolver itself is blocked. |
| `--allow-cleartext` | bool | `false` | Re-enables the `ws://` fallbacks at the end of the `wsn` ladder. Off by default so the secret path and `Vps-Noise` marker never cross the network in clear text. |

The browser profile also sends a current Chrome `User-Agent`,
`Accept-Language`, cache headers, and sets `Host` to the certificate identity
(never the resolved IP). The `wsn` upgrade additionally sends
`Origin: https://<host>`, which the server accepts only for the enrolled host.
A WebSocket upgrade offers `permessage-deflate`; the server declines it.

DNS is resolved inside the app, with no external DoH client or proxy. The
default is DoH to `https://8.8.8.8/dns-query` (TLS name `8.8.8.8`, HTTP
`Host: dns.google`) in `auto` mode: DoH first, system resolver only if the
DoH transport fails. The same resolver supplies the A records, the HTTPS RR
`ipv4hint`s, and ECH, and caches one combined answer per name (60 s floor,
1 h cap, 60 s for negatives), so a dial and its ECH lookup share one round
trip. HTTPS hints lead the candidate list: they are published by the zone
owner and survive an on-path resolver that rewrites the A answer.

Settings → **DNS / DoH** edits the mode, endpoint, TLS name, `Host` header,
bootstrap address, and ECH policy; **Test resolution** queries the selected
profile's host and reports the addresses, ECH size, and which resolver
answered. Empty fields mean the defaults. ECH is best-effort: a blocked
endpoint or a zone without HTTPS records simply means no ECH under `auto`.

On a network that filters direct ECH, the handshake still succeeds but ECH is
rejected and can take ~15 s before the native TLS fallback; setting ECH to
`off` keeps the direct path fast. ECH over a proxy route is normally accepted.

The cleartext change is intentional. A deployment that only speaks `ws://`
now needs the flag; without it the failure ends with:

```
cleartext WebSocket attempts are disabled by default; pass --allow-cleartext
or put a TLS front in front of the daemon
```

**Upgrade-gated nginx recipe.** Route the WebSocket path only when the client
actually asked to upgrade, so plain probes see the site's own 404 instead of
reaching the daemon:

```nginx
map $http_upgrade $vpsctl_upgrade {
  default     "";
  "websocket" "1";
}

server {
  listen 443 ssl;
  server_name example.com;

  location /ws {                       # must match --ws-path
    if ($vpsctl_upgrade = "") { return 404; }
    proxy_pass http://127.0.0.1:19996;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 1h;
  }

  location / { ... }                   # the site stays the default handler
}
```

Without nginx, the daemon itself answers a non-upgrade request on the path
with the neutral 404, so probing the path does not reveal it. Both `ws` and
`wsn` send a WebSocket control-frame ping every 30 s, which keeps an idle
session alive through Cloudflare's idle timeout; application pings remain the
faster liveness check during a shell session.

**Honest limits.** ALPN is `http/1.1` only (a fresh Chrome offers
`h2,http/1.1`), so a JA4 rule that keys on ALPN can still separate this client
from Chrome. `Vps-Noise: 1` is a static header, though it travels inside TLS
and is visible only to the TLS terminator. ECH hides the inner SNI but the
destination is still a Cloudflare IP and the ECH public name is visible.
Transfer sizes and timing remain observable.



## Development

```sh
make test          # go test -race ./...
make e2e           # build both binaries, spawn vpsctld, drive vpsctl end-to-end
make lint          # golangci-lint run
make fuzz          # go test -run=NONE -fuzz=FuzzReadFrame ./internal/protocol/
make clean         # remove bin/vpsctl and bin/vpsctld
make clean-enroll  # remove bin/client.enroll and bin/remote.client.enroll (explicit; not part of clean)
govulncheck ./...
```

Requires Go 1.27.1 (see `go.mod`).

The gRPC tunnel service is generated from `internal/server/tunnel.proto`:

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
protoc --go_out=. --go_opt=module=vpscontroller \
       --go-grpc_out=. --go-grpc_opt=module=vpscontroller \
       internal/server/tunnel.proto
```

Generated code is committed.
