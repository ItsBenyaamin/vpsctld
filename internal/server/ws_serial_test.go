package server

import (
	"math/big"
	"strings"
	"testing"
)

func TestPeerSerialStringGuardsRange(t *testing.T) {
	if got, ok := peerSerialString(big.NewInt(0xabc)); !ok || got != strings.Repeat("0", 29)+"abc" {
		t.Fatalf("small serial = %q/%v, want zero-padded 32-hex", got, ok)
	}
	max128 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	if got, ok := peerSerialString(max128); !ok || len(got) != 32 {
		t.Fatalf("128-bit serial = %q/%v, want ok 32-hex", got, ok)
	}
	tooWide := new(big.Int).Lsh(big.NewInt(1), 128)
	for name, s := range map[string]*big.Int{
		"nil":      nil,
		"negative": big.NewInt(-1),
		"129bit":   tooWide,
	} {
		if got, ok := peerSerialString(s); ok || got != "" {
			t.Errorf("%s serial = %q/%v, want refused", name, got, ok)
		}
	}
}
