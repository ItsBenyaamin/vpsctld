package protocol

import (
	"bytes"
	"testing"
)

func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{0x01, 0, 0, 0, 2, '{', '}'})
	f.Add([]byte{0x01, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x7f, 0, 0, 0, 1, 'x'})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ReadFrame(bytes.NewReader(data)) // must never panic
	})
}

func FuzzReadJSONHello(f *testing.F) {
	f.Add([]byte(`{"session":"run","op_id":"00112233445566778899aabbccddeeff","ts":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var h Hello
		_ = ReadJSON(bytes.NewReader(mustFrame(TypeHello, data)), TypeHello, &h)
	})
}

func mustFrame(t Type, payload []byte) []byte {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, t, payload); err != nil {
		// Oversized fuzz input: wrap nothing; ReadJSON will error out on EOF.
		return nil
	}
	return buf.Bytes()
}
