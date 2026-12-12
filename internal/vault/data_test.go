package vault

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDataCloneIsDeep(t *testing.T) {
	d := Data{
		Profiles: []Profile{{Name: "p", DeviceKey: []byte{1, 2}, ServerVerifyCA: []byte{3}}},
		Commands: []Command{{Name: "c"}},
	}
	c := d.Clone()
	c.Profiles[0].Name = "changed"
	c.Profiles[0].DeviceKey[0] = 9
	c.Profiles[0].ServerVerifyCA[0] = 9
	c.Commands[0].Name = "changed"

	if d.Profiles[0].Name != "p" || d.Profiles[0].DeviceKey[0] != 1 ||
		d.Profiles[0].ServerVerifyCA[0] != 3 || d.Commands[0].Name != "c" {
		t.Fatalf("clone aliased the source: %+v", d)
	}
}

// Vaults written before session history was removed carry a "sessions"
// key. Standard decoding (the same json.Unmarshal Open uses) ignores the
// unknown key, and the next save simply drops it.
func TestDataJSONDropsLegacySessionsKey(t *testing.T) {
	raw := []byte(`{"profiles":[{"id":"p1","name":"web"}],` +
		`"sessions":[{"id":"s1","name":"old","transcript_b64":"b2xk"}],` +
		`"commands":[{"id":"c1","name":"uptime"}],"settings":{"default_profile":"p1"}}`)
	var d Data
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("unmarshal legacy vault body: %v", err)
	}
	if len(d.Profiles) != 1 || d.Profiles[0].Name != "web" ||
		len(d.Commands) != 1 || d.Commands[0].Name != "uptime" {
		t.Fatalf("legacy body lost kept data: %+v", d)
	}
	out, err := json.Marshal(&d)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(out), "sessions") || strings.Contains(string(out), "transcript_b64") {
		t.Fatalf("re-saved body still carries sessions: %s", out)
	}
}
