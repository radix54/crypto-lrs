package lsag_test

import (
	"bytes"
	"testing"

	"github.com/radix54/crypto-lrs/lsag"
)

// FuzzVerify feeds Verify arbitrary messages and signature bytes over the first
// vector's ring and scope (NFR4: sigma reaches submission-service from anyone).
// Verify must never panic, and nothing but the vector's own (message,
// signature) pair may verify: any other accepted input would be a forgery or a
// second encoding of the same signature.
func FuzzVerify(f *testing.F) {
	v := loadVectors(f)[0]
	ring := newRing(f, decodeHexes(f, v.PublicKeys)...)
	msg, scope := []byte(v.Message), []byte(v.Scope)
	sig, tag := decodeHex(f, v.Signature), decodeHex(f, v.Tag)

	f.Add(msg, sig)
	f.Add(msg, sig[:len(sig)-1])
	f.Add([]byte{}, make([]byte, len(sig)))
	f.Fuzz(func(t *testing.T, gotMsg, gotSig []byte) {
		gotTag, err := lsag.Scheme{}.Verify(gotMsg, ring, scope, gotSig)
		if err != nil {
			if gotTag != nil {
				t.Fatalf("Verify returned tag %x with error %v", gotTag, err)
			}
			return
		}
		if !bytes.Equal(gotMsg, msg) || !bytes.Equal(gotSig, sig) || !bytes.Equal(gotTag, tag) {
			t.Fatalf("Verify accepted a new input: msg %x, sig %x, tag %x", gotMsg, gotSig, gotTag)
		}
	})
}
