package server

import (
	"context"
	"log"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"vpscontroller/internal/config"
	"vpscontroller/internal/pki"
	"vpscontroller/internal/protocol"
)

// handleEnroll signs a CSR for a passphrase-proven peer (spec §5.3). The
// enroll path bypasses the identity gate (bootstrap: no cert exists yet) and
// the session slot (bounded: one CSR, one response, then close) — but never
// the passphrase challenge. The allowlist mutation is flock-guarded
// read-modify-write, never from a snapshot, so it cannot resurrect a revoked
// device (C3, spec §5.10).
func (c *Core) handleEnroll(ctx context.Context, fw *frameWriter, h protocol.Hello, clientIP string) error {
	_ = ctx
	live, err := config.Load(c.dataDir)
	if err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "cannot enroll"})
		return err
	}
	if live.EnrollmentClosed {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "enrollment closed"})
		log.Printf("enrollment rejected (closed) from %s", clientIP)
		return errEnrollClosed
	}
	if h.DeviceName == "" || len(h.CSR) == 0 || len(h.NoisePub) != 32 {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: "invalid enrollment request"})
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
	// enrolled", M4) inside the exclusive config lock (C3).
	if err := config.Modify(c.dataDir, func(s *config.Server) error {
		return s.AddDevice(dev)
	}); err != nil {
		_ = fw.json(protocol.TypeError, protocol.ErrorMsg{Msg: err.Error()})
		log.Printf("enrollment rejected from %s: %v", clientIP, err)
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
