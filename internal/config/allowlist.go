package config

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"time"
)

// AddDevice appends or updates an allowlist entry (spec §5.3):
// same key → replace (idempotent re-enroll); same name + different key →
// reject so a name collision can never silently evict an existing device (M4).
func (s *Server) AddDevice(d Device) error {
	for i := range s.Authorized {
		e := &s.Authorized[i]
		if bytes.Equal(e.TlsPub, d.TlsPub) {
			e.Name = d.Name
			e.Serial = d.Serial
			e.NoisePub = d.NoisePub
			e.EnrolledAt = time.Now().UTC()
			return nil
		}
	}
	for _, e := range s.Authorized {
		if e.Name == d.Name {
			return errors.New("device name already enrolled")
		}
	}
	if d.EnrolledAt.IsZero() {
		d.EnrolledAt = time.Now().UTC()
	}
	s.Authorized = append(s.Authorized, d)
	return nil
}

// Revoke removes a device by name (spec §5.1 — immediate effect).
func (s *Server) Revoke(name string) error {
	before := len(s.Authorized)
	s.Authorized = slices.DeleteFunc(s.Authorized, func(d Device) bool {
		return d.Name == name
	})
	if len(s.Authorized) == before {
		return fmt.Errorf("no device named %q", name)
	}
	return nil
}

// IsAuthorized checks the SPKI pin: the serial indexes the entry, but the
// peer's public key must match in constant time (C1 — serial alone is never
// sufficient).
func (s *Server) IsAuthorized(serial string, peerPub []byte) bool {
	if serial == "" || len(peerPub) == 0 {
		return false
	}
	for _, e := range s.Authorized {
		if e.Serial == serial {
			return subtle.ConstantTimeCompare(e.TlsPub, peerPub) == 1
		}
	}
	return false
}

// HasNoisePeer reports whether the handshake-extracted Noise static is
// allowlisted (M3: session auth uses only the handshake-extracted static,
// never Hello.NoisePub).
func (s *Server) HasNoisePeer(pub [32]byte) bool {
	for _, e := range s.Authorized {
		if len(e.NoisePub) == 32 && bytes.Equal(e.NoisePub, pub[:]) {
			return true
		}
	}
	return false
}
