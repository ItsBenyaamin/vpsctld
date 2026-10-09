package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// tlsServerConfig builds the TLS 1.3 server config from dataDir/keys
// (written by `vpsctld init`). Certificates are re-read from disk on every
// listener start (pinned by rotation re-signing the leaf from the on-disk
// CA — invariant 1, no reload watcher needed).
//
// requireClientCert is false for the mux listener: the enroll path arrives
// WITHOUT a client certificate, so ClientAuth is VerifyIfGiven (verify when
// presented) and the application-level PeerSerial gate in ServeConn enforces
// presence for every normal session — certless peers never reach a handler.
// Callers that never accept enrollment pass true (RequireAndVerifyClientCert).
//
// Session resumption is disabled (spec §7) so a resumed session can never
// skip client-certificate re-verification.
func tlsServerConfig(dataDir string, requireClientCert bool) (*tls.Config, error) {
	keys := filepath.Join(dataDir, "keys")
	cert, err := tls.LoadX509KeyPair(filepath.Join(keys, "server.crt"), filepath.Join(keys, "server.key"))
	if err != nil {
		return nil, fmt.Errorf("load server keypair: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(keys, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("load CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid CA certificate")
	}
	clientAuth := tls.VerifyClientCertIfGiven
	if requireClientCert {
		clientAuth = tls.RequireAndVerifyClientCert
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              pool,
		NextProtos:             []string{"h2"}, // grpc-go enforces ALPN since 1.67 (h2); other clients offer none → no negotiation
		ClientAuth:             clientAuth,
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}, nil
}
