package vault

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func sampleData() Data {
	return Data{
		Profiles: []Profile{testProfile(), {
			ID: "p2", Name: "db", Host: "db.example.com", Port: 8443,
			AuthorizedSerial: "77",
			UpdatedAt:        time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		}},
		Sessions: []SessionRec{{
			ID: "s1", ProfileID: "p1", Kind: "put", Name: "/etc/hosts",
			CreatedAt:  time.Date(2026, 10, 9, 0, 0, 0, 0, time.UTC),
			Transcript: []byte("1024 bytes\n"), ExitCode: 0,
			TransferLog: []string{"put /etc/hosts 1024B sha256=ab…"},
		}},
		Settings: Settings{DefaultProfile: "p1", DownloadDir: "/home/u/dl"},
	}
}

// Round-trip with nested profiles+sessions preserves every field.
func TestExportRejectsEmptyPassphrase(t *testing.T) {
	if _, err := Export(sampleData(), ""); err == nil {
		t.Fatal("empty export passphrase accepted")
	}
}

func TestExportRoundTrip(t *testing.T) {
	in := sampleData()
	blob, err := Export(in, "export-pass")
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	out, err := Import(blob, "export-pass")
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if string(marshalData(t, &in)) != string(marshalData(t, out)) {
		t.Fatalf("round-trip mismatch:\nwant %s\ngot  %s",
			marshalData(t, &in), marshalData(t, out))
	}
	// Two exports of identical data differ (fresh salt/nonce).
	blob2, err := Export(in, "export-pass")
	if err != nil {
		t.Fatalf("Export 2: %v", err)
	}
	if bytes.Equal(blob, blob2) {
		t.Fatal("two exports are byte-identical — salt/nonce not fresh")
	}
}

func TestImportWrongPassphraseExact(t *testing.T) {
	blob, err := Export(sampleData(), "right")
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	_, err = Import(blob, "wrong")
	if err == nil || err.Error() != "cannot decrypt export — wrong passphrase" {
		t.Fatalf("want exact %q, got %v", "cannot decrypt export — wrong passphrase", err)
	}
}

func TestImportGarbageNotExport(t *testing.T) {
	_, err := Import([]byte("this is definitely not an export file"), "x")
	if err == nil || err.Error() != "not an export file" {
		t.Fatalf("want exact %q, got %v", "not an export file", err)
	}
}

// Truncated files error, never panic — every prefix below the header is
// checked exhaustively (cheap, fails pre-KDF), plus sampled prefixes of the
// ciphertext region (each of those runs a real Argon2id derivation).
func TestImportTruncatedNeverPanics(t *testing.T) {
	blob, err := Export(sampleData(), "pw")
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	const hdr = 4 + 1 + saltLen + nonceLen + 16
	for n := 0; n <= hdr && n <= len(blob); n++ {
		if _, err := Import(blob[:n], "pw"); err == nil {
			t.Fatalf("truncated to %d bytes imported cleanly", n)
		}
	}
	for n := hdr + 1; n < len(blob); n += 97 { // sparse sample of the CT region
		if _, err := Import(blob[:n], "pw"); err == nil {
			t.Fatalf("truncated to %d bytes imported cleanly", n)
		}
	}
}

func TestImportUnsupportedVersion(t *testing.T) {
	blob, err := Export(sampleData(), "pw")
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	blob[4] = 9
	if _, err := Import(blob, "pw"); !errors.Is(err, ErrVersion) {
		t.Fatalf("want ErrVersion, got %v", err)
	}
}
