package server

import (
	"crypto/subtle"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"

	"vpscontroller/internal/config"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
)

// validDeviceName bounds the enrolled name (spec §5.3): it becomes the
// certificate CN, the allowlist key, and a one-line entry in the auth log
// and config.json, so it must stay printable and bounded — an unbounded or
// control-character-bearing name lets one client inject fake log lines or
// inflate the config file before it is even authorized.
func validDeviceName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// handleEnroll signs a CSR for a passphrase-proven peer (spec §5.3). The
// enroll path bypasses the identity gate (bootstrap: no cert exists yet) and
// the session slot (bounded: one CSR, one response, then close) — but never
// the passphrase challenge. The allowlist mutation is flock-guarded
// read-modify-write, never from a snapshot, so it cannot resurrect a revoked
// device (C3, spec §5.10).
func (c *Core) handleEnroll(fw *frameWriter, h protocol.Hello, clientIP string) error {
	live, err := config.Load(c.dataDir)
	if err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot enroll"})
		return err
	}
	if live.EnrollmentClosed {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "enrollment closed"})
		log.Printf("enrollment rejected (closed) from %s", clientIP)
		c.authFail(clientIP) // post-challenge rejects also burn (review #4)
		return errEnrollClosed
	}
	if h.DeviceName == "" || len(h.CSR) == 0 || len(h.NoisePub) != 32 || !validDeviceName(h.DeviceName) {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "invalid enrollment request"})
		c.authFail(clientIP)
		return errors.New("invalid enrollment request")
	}

	certPEM, serial, err := pki.SignCSR(h.CSR, h.DeviceName, c.dataDir)
	if err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot enroll"})
		return err
	}

	// SPKI pin straight from the CSR (C1) — SignCSR already validated the
	// PEM, signature and Ed25519 key type.
	block, _ := pem.Decode(h.CSR)
	if block == nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot enroll"})
		return errors.New("cannot enroll: csr not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot enroll"})
		return err
	}
	spki, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot enroll"})
		return err
	}

	dev := config.Device{
		Name:     h.DeviceName,
		Serial:   serial,
		TlsPub:   spki,
		NoisePub: append([]byte(nil), h.NoisePub...),
	}
	// AddDevice rejects same-name-different-key ("device name already
	// enrolled", M4) inside the exclusive config lock (C3). Re-check the
	// window under that same lock: revoke closes enrollment concurrently,
	// and the earlier load must not win a TOCTOU race.
	if err := config.Modify(c.dataDir, func(s *config.Server) error {
		if s.EnrollmentClosed {
			return errEnrollClosed
		}
		return s.AddDevice(dev)
	}); err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: err.Error()})
		log.Printf("enrollment rejected from %s: %v", clientIP, err)
		c.authFail(clientIP)
		return err
	}

	// Write-through to the settings snapshot for observability; every
	// authorization decision still re-loads from disk (C3).
	c.cfgMu.Lock()
	replaced := false
	for i := range c.cfg.Authorized {
		if c.cfg.Authorized[i].Name == dev.Name {
			c.cfg.Authorized[i] = dev
			replaced = true
		}
	}
	if !replaced {
		c.cfg.Authorized = append(c.cfg.Authorized, dev)
	}
	c.cfgMu.Unlock()

	// One signed cert, one response: cert PEM as a single Stdout frame,
	// then Exit{0} — no op entry (enroll is not deduplicated; re-enrolling
	// the same key is idempotent by design).
	log.Printf("device %q enrolled from %s serial=%s", dev.Name, clientIP, dev.Serial)
	if err := fw.write(protocol.TypeStdout, certPEM); err != nil {
		return err
	}
	return writeExit(fw, nil, 0)
}

// handleRenew re-signs an allowlisted device's CSR with the SAME serial
// (spec §5.1.1/H5). The identity was already proven: the TLS chain passed
// and authorized(meta) matched serial+SPKI; the CSR's pubkey must equal the
// handshake-extracted SPKI or the renewal is rejected — a renew can never
// register a new key.
//
// ORDERING INVARIANT (M-7): reachable ONLY from serveAfterHello's dispatch
// (step 9), i.e. strictly AFTER authorized(meta) — the SPKI match against
// meta.PeerPub below is the second half of the identity check, not a stand-
// alone one. Never call this from a transport before the allowlist gate: a
// renew must not be reachable by any peer that has not already matched an
// allowlisted serial+SPKI on this very connection.
func (c *Core) handleRenew(cc connCtx, meta ConnMeta) error {
	fw, h := cc.fw, cc.h
	if len(h.CSR) == 0 {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "invalid renewal request"})
		return errors.New("invalid renewal request")
	}
	live, err := config.Load(c.dataDir)
	if err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot renew"})
		return err
	}
	var serial, name string
	for _, d := range live.Authorized {
		if subtle.ConstantTimeCompare(d.TlsPub, meta.PeerPub) == 1 {
			serial, name = d.Serial, d.Name
			break
		}
	}
	if serial == "" {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "device not authorized"})
		log.Printf("renewal rejected from %s: not in allowlist", meta.ClientIP)
		return errNotAuthorized
	}
	block, _ := pem.Decode(h.CSR)
	if block == nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot renew"})
		return errors.New("invalid csr: not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot renew"})
		return err
	}
	spki, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil || subtle.ConstantTimeCompare(spki, meta.PeerPub) != 1 {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot renew"})
		log.Printf("renewal rejected from %s: csr key does not match enrolled key", meta.ClientIP)
		return errors.New("renewal key does not match enrolled key")
	}
	certPEM, err := pki.RenewClientCert(h.CSR, name, serial, c.dataDir)
	if err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot renew"})
		return err
	}
	log.Printf("device %q certificate renewed from %s serial=%s", name, meta.ClientIP, serial)
	// The client acts on this response the moment it arrives and may open a
	// new session immediately (renew followed by run). Free the slot before
	// the answer goes out so the follow-up never sees a stale "busy".
	if cc.release != nil {
		cc.release()
	}
	if err := fw.write(protocol.TypeStdout, certPEM); err != nil {
		return err
	}
	// Renew is op-deduplicated: fw.write recorded the cert frame via the
	// bound entry, and the Exit must be recorded too so a duplicate
	// renew replays cert+Exit instead of an empty result.
	return writeExit(fw, cc.entry, 0)
}
