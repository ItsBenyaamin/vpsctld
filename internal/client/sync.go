// LAN sync pairing mode (spec §6.5): one machine serves its vault behind a
// single-use pairing code for 5 minutes; the other joins, sees a diff, and
// merges only after explicit confirmation. Clocks never cross the network —
// only the serving side's timer matters.
package client

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"vpscontroller/internal/auth"
	"vpscontroller/internal/noiseconn"
	"vpscontroller/internal/vault"
)

// syncPSKInfo is the Argon2id salt label for pairing-code → PSK derivation
// (spec §6.5).
const syncPSKInfo = "vps-sync-v1"

// errPairing is the stable pairing failure (spec §7) — wrong code, exhausted
// attempts, expired window, or a single-use listener that already served its
// one join. The joiner cannot distinguish these, and distinguishing them
// would leak serve-side state to the network.
var errPairing = errors.New("pairing failed (wrong code or expired)")

// codeAttemptsErr reports a pairing failure (see errPairing).
func codeAttemptsErr() error { return errPairing }

// LanIPs lists non-loopback IPv4 candidates for the printed sync address.
func LanIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil {
				continue
			}
			out = append(out, ipnet.IP.String())
		}
	}
	return out
}

// GenCode returns a 32-hex-char (128-bit) pairing code from crypto/rand
// (spec §6.5).
func GenCode() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// FormatCode groups a code as "xxxx xxxx xxxx ..." for display.
func FormatCode(code string) string {
	var sb strings.Builder
	for i, r := range code {
		if i > 0 && i%4 == 0 {
			sb.WriteByte(' ')
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// Diff summarizes what a remote vault would change locally, for the
// explicit-confirmation dialog (spec §6.5 invariant 3).
type Diff struct {
	ProfilesAdded   int
	ProfilesUpdated int
	SessionsAdded   int
	CommandsAdded   int
	CommandsUpdated int
	Details         []string
}

// DiffOf compares local against remote for display. Updated means the same
// profile ID exists on both sides with different content timestamps.
func DiffOf(local, remote *vault.Data) Diff {
	var d Diff
	locProf := map[string]vault.Profile{}
	for _, p := range local.Profiles {
		locProf[p.ID] = p
	}
	for _, p := range remote.Profiles {
		lp, ok := locProf[p.ID]
		if !ok {
			d.ProfilesAdded++
			d.Details = append(d.Details, "profile added: "+p.Name)
			continue
		}
		if !p.UpdatedAt.Equal(lp.UpdatedAt) {
			d.ProfilesUpdated++
			d.Details = append(d.Details, "profile updated: "+p.Name)
		}
	}
	locSess := map[string]bool{}
	for _, s := range local.Sessions {
		locSess[s.ID] = true
	}
	for _, s := range remote.Sessions {
		if !locSess[s.ID] {
			d.SessionsAdded++
			d.Details = append(d.Details, "session added: "+s.Name)
		}
	}
	locCmd := map[string]vault.Command{}
	for _, c := range local.Commands {
		locCmd[c.ID] = c
	}
	for _, c := range remote.Commands {
		if c.Deleted {
			continue
		}
		lc, ok := locCmd[c.ID]
		if !ok {
			d.CommandsAdded++
			d.Details = append(d.Details, "command added: "+c.Name)
			continue
		}
		if lc.Deleted {
			// Only a newer remote edit resurrects a local tombstone.
			if c.UpdatedAt.After(lc.UpdatedAt) {
				d.CommandsAdded++
				d.Details = append(d.Details, "command added: "+c.Name)
			}
			continue
		}
		if !c.UpdatedAt.Equal(lc.UpdatedAt) {
			d.CommandsUpdated++
			d.Details = append(d.Details, "command updated: "+c.Name)
		}
	}
	return d
}

// clampTime guards against future-timestamp overwrite injection: stamps
// more than 5 minutes ahead of now collapse to now (spec §6.5 invariant 3).
func clampTime(t, now time.Time) time.Time {
	if t.After(now.Add(5 * time.Minute)) {
		return now
	}
	return t
}

// mergeTranscripts keeps the longer side when one transcript extends the
// other (re-sync of an unchanged session), else concatenates so no recorded
// bytes are lost.
func mergeTranscripts(a, b []byte) []byte {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	if bytes.Equal(a, b) {
		return a
	}
	if bytes.HasPrefix(b, a) {
		return b
	}
	if bytes.HasPrefix(a, b) {
		return a
	}
	return append(append([]byte(nil), a...), b...)
}

// Merge combines a (local) and b (incoming) under the spec §6.5 rules:
// profiles by ID with later clamped UpdatedAt winning, sessions unioned by
// ID with transcripts never lost, settings from the later side. Timestamps
// further than 5 minutes in the future are clamped before comparison so an
// injected future stamp cannot overwrite a real one.
func Merge(a, b vault.Data, now time.Time) vault.Data {
	out := vault.Data{Settings: a.Settings}
	idx := map[string]int{}
	out.Profiles = append([]vault.Profile{}, a.Profiles...)
	for i, p := range out.Profiles {
		idx[p.ID] = i
	}
	for _, p := range b.Profiles {
		i, ok := idx[p.ID]
		if !ok {
			out.Profiles = append(out.Profiles, p)
			continue
		}
		if clampTime(p.UpdatedAt, now).After(clampTime(out.Profiles[i].UpdatedAt, now)) {
			out.Profiles[i] = p
		}
	}
	sidx := map[string]int{}
	out.Sessions = append([]vault.SessionRec{}, a.Sessions...)
	for i, s := range out.Sessions {
		sidx[s.ID] = i
	}
	for _, s := range b.Sessions {
		i, ok := sidx[s.ID]
		if !ok {
			out.Sessions = append(out.Sessions, s)
			continue
		}
		cur := out.Sessions[i]
		s.Transcript = mergeTranscripts(cur.Transcript, s.Transcript)
		if clampTime(s.UpdatedAt, now).After(clampTime(cur.UpdatedAt, now)) {
			out.Sessions[i] = s
		} else {
			cur.Transcript = s.Transcript
			out.Sessions[i] = cur
		}
	}
	cidx := map[string]int{}
	out.Commands = append([]vault.Command{}, a.Commands...)
	for i, c := range out.Commands {
		cidx[c.ID] = i
	}
	for _, c := range b.Commands {
		i, ok := cidx[c.ID]
		if !ok {
			out.Commands = append(out.Commands, c)
			continue
		}
		if clampTime(c.UpdatedAt, now).After(clampTime(out.Commands[i].UpdatedAt, now)) {
			out.Commands[i] = c
		}
	}
	if clampTime(b.Settings.UpdatedAt, now).After(clampTime(a.Settings.UpdatedAt, now)) {
		out.Settings = b.Settings
	}
	return out
}

// syncPayload is the one-shot transfer after a successful pairing
// handshake: the full vault body plus the sender's timestamp (informational
// only — merge clamps it; serve-side TTL never crosses the wire).
type syncPayload struct {
	Data   vault.Data `json:"data"`
	SentAt time.Time  `json:"sent_at"`
}

// syncPSK derives the Noise PSK from the pairing code (spec §6.5).
func syncPSK(code string) []byte {
	return auth.KDF(code, []byte(syncPSKInfo))
}

// SyncServe pairs exactly one joiner (spec §6.5): the listener times out
// after timeout (serve-side clock only), refuses after 3 failed handshakes,
// and closes after one successful transfer. The returned listener is the
// same one (already closed) so callers can print its address after return.
func SyncServe(l net.Listener, code string, data vault.Data, timeout time.Duration) (net.Listener, error) {
	psk := syncPSK(code)
	timer := time.AfterFunc(timeout, func() { l.Close() })
	defer timer.Stop()
	fails := 0
	for {
		conn, err := l.Accept()
		if err != nil {
			// Timer or a prior close ended the window.
			return l, fmt.Errorf("pairing expired: %w", err)
		}
		stream, err := noiseconn.PSKStream(conn, psk, false)
		if err != nil {
			conn.Close()
			fails++
			if fails >= 3 {
				l.Close()
				return l, codeAttemptsErr()
			}
			continue
		}
		// Single-use: stop accepting before the payload leaves.
		l.Close()
		payload := syncPayload{Data: data, SentAt: time.Now()}
		err = json.NewEncoder(stream).Encode(&payload)
		stream.Close()
		conn.Close()
		return l, err
	}
}

// SyncJoin connects to a serve listener, authenticates with the pairing
// code, and receives the remote vault plus a display diff. It never mutates
// local — the caller shows the diff and merges only after confirmation
// (spec §6.5 invariant 3). Every failure mode returns codeAttemptsErr so a
// network observer learns nothing about the serve side's state.
func SyncJoin(addr, code string, local *vault.Data) (vault.Data, Diff, error) {
	var zero vault.Data
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return zero, Diff{}, codeAttemptsErr()
	}
	defer conn.Close()
	stream, err := noiseconn.PSKStream(conn, syncPSK(code), true)
	if err != nil {
		return zero, Diff{}, codeAttemptsErr()
	}
	defer stream.Close()
	var payload syncPayload
	if err := json.NewDecoder(stream).Decode(&payload); err != nil {
		return zero, Diff{}, codeAttemptsErr()
	}
	return payload.Data, DiffOf(local, &payload.Data), nil
}
