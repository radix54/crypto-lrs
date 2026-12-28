package lrs

import (
	"encoding/hex"
	"testing"
)

// TestScope pins the bytes of a link scope: another encoding would change every
// linkage tag.
func TestScope(t *testing.T) {
	got := hex.EncodeToString(Scope("test/link/v1", []byte{0x00, 0x01, 0xfe, 0xff}))
	if want := "746573742f6c696e6b2f7631" + "0001feff"; got != want {
		t.Fatalf("Scope = %s, want %s", got, want)
	}
}
