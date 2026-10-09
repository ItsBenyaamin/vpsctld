package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		typ     Type
		payload []byte
	}{
		{"empty", TypePing, nil},
		{"data", TypeStdout, []byte("hello\x00\xff")},
		{"max-stdout", TypeStdout, bytes.Repeat([]byte{0xab}, 32<<10)},
		{"max-chunk", TypeFileChunk, bytes.Repeat([]byte{0xcd}, 64<<10+8)},
		{"max-control", TypeHello, bytes.Repeat([]byte{0x7f}, 4<<10)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteFrame(&buf, tt.typ, tt.payload); err != nil {
				t.Fatal(err)
			}
			got, payload, err := ReadFrame(&buf)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.typ || !bytes.Equal(payload, tt.payload) {
				t.Fatalf("got %v %q", got, payload)
			}
		})
	}
}

func TestWriteFrameRejectsUnknownType(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, 0x7f, []byte("x")); err == nil || !strings.Contains(err.Error(), "unknown frame type") {
		t.Fatalf("want unknown-type error, got %v", err)
	}
}

func TestWriteFrameRejectsOverPerTypeCap(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TypeStdout, make([]byte, 33<<10)); err == nil {
		t.Fatal("TypeStdout >32KiB accepted")
	}
	buf.Reset()
	if err := WriteFrame(&buf, TypeHello, make([]byte, 4097)); err == nil {
		t.Fatal("TypeHello >4KiB accepted")
	}
}

func TestReadFrameRejectsPerTypeOversize(t *testing.T) {
	// FileChunk declared length 65545 (> 64KiB+8) but under MaxPayload.
	hdr := []byte{byte(TypeFileChunk), 0x00, 0x01, 0x00, 0x09}
	if _, _, err := ReadFrame(bytes.NewReader(hdr)); err == nil || !strings.Contains(err.Error(), "payload too large") {
		t.Fatalf("want per-type oversize error, got %v", err)
	}
}

func TestReadFrameRejectsOversize(t *testing.T) {
	hdr := []byte{byte(TypeStdout), 0x00, 0x20, 0x00, 0x01} // length > MaxPayload
	if _, _, err := ReadFrame(bytes.NewReader(hdr)); err == nil || !strings.Contains(err.Error(), "payload too large") {
		t.Fatalf("want oversize error, got %v", err)
	}
}

func TestControlFrameCap4K(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TypeHello, make([]byte, 5000)); err == nil || !strings.Contains(err.Error(), "payload too large") {
		t.Fatalf("control frame >4KiB accepted: %v", err)
	}
}

func TestReadJSONRejectsUnknownFields(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TypeHello, []byte(`{"session":"run","evil":1}`)); err != nil {
		t.Fatal(err)
	}
	var h Hello
	if err := ReadJSON(&buf, TypeHello, &h); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("want unknown-field error, got %v", err)
	}
}

func TestReadJSONRequiresOpID(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TypeHello, []byte(`{"session":"run"}`)); err != nil {
		t.Fatal(err)
	}
	var h Hello
	if err := ReadJSON(&buf, TypeHello, &h); err == nil || !strings.Contains(err.Error(), "missing op_id") {
		t.Fatalf("want missing op_id error, got %v", err)
	}
}

func TestReadFrameRejectsUnknownType(t *testing.T) {
	raw := []byte{0x7f, 0, 0, 0, 1, 'x'}
	if _, _, err := ReadFrame(bytes.NewReader(raw)); err == nil || !strings.Contains(err.Error(), "unknown frame type") {
		t.Fatalf("want unknown-type error, got %v", err)
	}
}

func hexOpID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func TestJSONHelpers(t *testing.T) {
	var buf bytes.Buffer
	want := Hello{Session: "run", Cmd: "uptime", OpID: hexOpID(t), Ts: 1728000000}
	if err := WriteJSON(&buf, TypeHello, want); err != nil {
		t.Fatal(err)
	}
	var got Hello
	if err := ReadJSON(&buf, TypeHello, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func TestChunkCodec(t *testing.T) {
	b := EncodeChunk(4096, []byte("abc"))
	off, data, err := DecodeChunk(b)
	if err != nil || off != 4096 || string(data) != "abc" {
		t.Fatalf("%d %q %v", off, data, err)
	}
	if _, _, err := DecodeChunk([]byte{1, 2}); err == nil {
		t.Fatal("want short-chunk error")
	}
}
