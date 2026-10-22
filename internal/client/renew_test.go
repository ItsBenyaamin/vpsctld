package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestVerifyRenewedCert(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, priv)})
	mkCert := func(pub ed25519.PublicKey, serial int64) []byte {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "dev"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}

	good := mkCert(priv.Public().(ed25519.PublicKey), 7)
	if err := verifyRenewedCert(good, keyPEM, "00000000000000000000000000000007"); err != nil {
		t.Fatalf("valid renewal rejected: %v", err)
	}
	if err := verifyRenewedCert(mkCert(otherPub, 7), keyPEM, "00000000000000000000000000000007"); err == nil {
		t.Fatal("accepted a certificate for a different key")
	}
	if err := verifyRenewedCert(good, keyPEM, "00000000000000000000000000000008"); err == nil {
		t.Fatal("accepted a certificate with a different serial")
	}
}
