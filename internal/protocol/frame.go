package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// EncodeFrame returns the fully framed bytes ([1B type][4B BE length][payload])
// with the same validation as WriteFrame — callers that must both record and
// send a frame use it so the recorded bytes are exactly what went on the wire.
func EncodeFrame(t Type, payload []byte) ([]byte, error) {
	if !validTypes[t] {
		return nil, fmt.Errorf("unknown frame type %#02x", byte(t))
	}
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("payload too large: %d", len(payload))
	}
	if len(payload) > maxPayloadFor(t) {
		return nil, fmt.Errorf("payload too large: %d > cap %d for type %#02x", len(payload), maxPayloadFor(t), byte(t))
	}
	out := make([]byte, 5+len(payload))
	out[0] = byte(t)
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out, nil
}

// WriteFrame frames payload as [1B type][4B BE length][payload] and writes it.
// Both the absolute MaxPayload ceiling and the per-type cap are enforced.
func WriteFrame(w io.Writer, t Type, payload []byte) error {
	b, err := EncodeFrame(t, payload)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadFrame reads one frame, enforcing type validity and per-type caps.
func ReadFrame(r io.Reader) (Type, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	t := Type(hdr[0])
	if !validTypes[t] {
		return 0, nil, fmt.Errorf("unknown frame type %#02x", byte(t))
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > MaxPayload {
		return 0, nil, fmt.Errorf("payload too large: %d", n)
	}
	if n > uint32(maxPayloadFor(t)) {
		return 0, nil, fmt.Errorf("payload too large: %d", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return t, payload, nil
}

// WriteJSON marshals v and writes it as frame t.
func WriteJSON(w io.Writer, t Type, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, t, b)
}

// ReadJSON reads one frame of type want and strict-decodes its JSON payload
// (DisallowUnknownFields). For TypeHello the op_id is validated here.
func ReadJSON(r io.Reader, want Type, v any) error {
	t, payload, err := ReadFrame(r)
	if err != nil {
		return err
	}
	if t != want {
		return fmt.Errorf("expected frame %#02x, got %#02x", byte(want), byte(t))
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if want == TypeHello {
		h, ok := v.(*Hello)
		if !ok {
			return errors.New("TypeHello requires *protocol.Hello")
		}
		if h.OpID == "" {
			return errors.New("missing op_id")
		}
		if b, err := hex.DecodeString(h.OpID); err != nil || len(b) != 16 {
			return errors.New("missing op_id")
		}
	}
	return nil
}

// DecodeAck decodes an Ack payload, tolerating an empty body so an older
// server's bare ack still parses (it simply advertises no capabilities).
func DecodeAck(payload []byte) Ack {
	var ack Ack
	if len(payload) == 0 {
		return ack
	}
	_ = json.Unmarshal(payload, &ack)
	return ack
}

// EncodeChunk prefixes data with an 8-byte BE offset (spec §5.6 FileChunk).
func EncodeChunk(offset int64, data []byte) []byte {
	out := binary.BigEndian.AppendUint64(nil, uint64(offset))
	return append(out, data...)
}

// DecodeChunk splits a FileChunk payload into offset + data.
func DecodeChunk(b []byte) (int64, []byte, error) {
	if len(b) < 8 {
		return 0, nil, errors.New("chunk too short")
	}
	return int64(binary.BigEndian.Uint64(b[:8])), b[8:], nil
}
