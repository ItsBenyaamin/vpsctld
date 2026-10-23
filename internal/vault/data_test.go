package vault

import "testing"

func TestDataCloneIsDeep(t *testing.T) {
	d := Data{
		Profiles: []Profile{{Name: "p", DeviceKey: []byte{1, 2}, ServerVerifyCA: []byte{3}}},
		Sessions: []SessionRec{{Name: "s", Transcript: []byte("old"), TransferLog: []string{"x"}}},
		Commands: []Command{{Name: "c"}},
	}
	c := d.Clone()
	c.Profiles[0].Name = "changed"
	c.Profiles[0].DeviceKey[0] = 9
	c.Profiles[0].ServerVerifyCA[0] = 9
	c.Sessions[0].Transcript[0] = 'X'
	c.Sessions[0].TransferLog[0] = "changed"
	c.Commands[0].Name = "changed"

	if d.Profiles[0].Name != "p" || d.Profiles[0].DeviceKey[0] != 1 ||
		d.Profiles[0].ServerVerifyCA[0] != 3 || d.Sessions[0].Transcript[0] != 'o' ||
		d.Sessions[0].TransferLog[0] != "x" || d.Commands[0].Name != "c" {
		t.Fatalf("clone aliased the source: %+v", d)
	}
}
