# Product

vpsctl is a terminal client for emergency access to a VPS — the tool you reach
for when SSH is broken or blocked, often from a censored network, possibly in a
hurry. It connects over one of five transports (tcp/ws/grpc/wsn/http), and
offers interactive shells, one-off runs, resumable file transfers, and profile
management, all configured from a password-encrypted vault. A companion daemon
(vpsctld) runs on the server as root.

Users pick it at the worst moment — locked out, network hostile, clock
ticking. The TUI must therefore be legible at a glance, honest about
connection state, and fast to drive by keyboard. Delight is welcome; confusion
is not. The threat model (censored networks) also means transport state —
which protocol connected, whether ECH/DoH/hardening are active — is real,
decision-relevant information, not decoration.

## Users

- The operator themselves, solo, on their own machines (potentially Windows
  terminals as well as Linux).
- Intermediate-to-expert terminal users; keyboard-first, mouse-free.

## Visual direction (2026-12-13 redesign)

Mode: **Operate**. Reference feel: **btop** — a dense monitoring dashboard:
titled bordered panels, bright section headers, gauges and sparklines fed by
real data, color used semantically (state, not decoration). Applied to a
task tool, so density serves scanability: connection/profile state, transfer
progress, and errors must be findable in under a second.

Themes: **adaptive** — detect terminal background (lipgloss/termenv) and pick
a dark or light token set; both must pass contrast (body ≥ 4.5:1).
