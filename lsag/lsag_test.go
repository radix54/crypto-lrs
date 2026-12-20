package lsag_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"testing"

	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

func TestLinkabilityByRound(t *testing.T) {
	scheme := lsag.Scheme{}
	publicA, secretA, err := scheme.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	publicB, secretB, err := scheme.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ring := newRing(t, publicB, publicA)
	firstRound := lrs.Scope("anon-fb/round/", []byte("1"))
	secondRound := lrs.Scope("anon-fb/round/", []byte("2"))
	verifyFeedback := func(msg, scope, public, secret []byte) lrs.Tag {
		t.Helper()
		sig, err := scheme.Sign(msg, ring, scope, ring.Index(public), secret)
		if err != nil {
			t.Fatal(err)
		}
		tag, err := scheme.Verify(msg, ring, scope, sig)
		if err != nil || len(tag) != lsag.PublicKeySize {
			t.Fatalf("Verify returned tag length %d and error %v", len(tag), err)
		}
		return tag
	}
	first := verifyFeedback([]byte("first feedback"), firstRound, publicA, secretA)
	sameRound := verifyFeedback([]byte("second feedback"), firstRound, publicA, secretA)
	otherRound := verifyFeedback([]byte("first feedback"), secondRound, publicA, secretA)
	otherSigner := verifyFeedback([]byte("first feedback"), firstRound, publicB, secretB)
	if !bytes.Equal(first, sameRound) || bytes.Equal(first, otherRound) || bytes.Equal(first, otherSigner) {
		t.Fatal("linkage tags did not distinguish signers and rounds as expected")
	}
}

func TestVerifyInput(t *testing.T) {
	scheme := lsag.Scheme{}
	public, secret, err := scheme.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ring := newRing(t, public)
	msg, scope := []byte("feedback"), []byte("test scope")
	sig, err := scheme.Sign(msg, ring, scope, 0, secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, empty := range [][]byte{nil, {}} {
		if _, err := scheme.Sign(msg, ring, empty, 0, secret); !errors.Is(err, lrs.ErrEmptyScope) {
			t.Errorf("Sign with scope %#v returned %v, want ErrEmptyScope", empty, err)
		}
		if _, err := scheme.Verify(msg, ring, empty, sig); !errors.Is(err, lrs.ErrEmptyScope) {
			t.Errorf("Verify with scope %#v returned %v, want ErrEmptyScope", empty, err)
		}
	}
	for _, tc := range []struct {
		name  string
		msg   []byte
		scope []byte
		sig   []byte
	}{
		{"wrong message", []byte("changed"), scope, sig},
		{"wrong scope", msg, []byte("second round"), sig},
		{"truncated signature", msg, scope, sig[:len(sig)-1]},
		{"trailing byte", msg, scope, append(bytes.Clone(sig), 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tag, err := scheme.Verify(tc.msg, ring, tc.scope, tc.sig); tag != nil || !errors.Is(err, lrs.ErrInvalidSignature) {
				t.Fatalf("Verify = (%x, %v), want (nil, ErrInvalidSignature)", tag, err)
			}
		})
	}
	identity := make([]byte, lsag.PublicKeySize)
	identity[0] = 1
	if _, err := scheme.Verify(msg, newRing(t, identity), scope, sig); !errors.Is(err, lrs.ErrInvalidPublicKey) {
		t.Errorf("Verify with identity public key returned %v", err)
	}
	if _, err := scheme.Sign(msg, ring, scope, 0, make([]byte, len(secret))); !errors.Is(err, lrs.ErrInvalidSecretKey) {
		t.Errorf("Sign with zero secret key returned %v", err)
	}
	otherPublic, _, err := scheme.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scheme.Sign(msg, newRing(t, otherPublic), scope, 0, secret); !errors.Is(err, lrs.ErrNotMember) {
		t.Errorf("Sign with a mismatched secret key returned %v", err)
	}
}

func TestSignatureSize(t *testing.T) {
	scheme := lsag.Scheme{}
	for n, want := range map[int]int{-1: -1, 0: -1, 1: 96, 2: 128, 3: 160, 10: 384, math.MaxInt: -1} {
		if got := scheme.SignatureSize(n); got != want {
			t.Errorf("SignatureSize(%d) = %d, want %d", n, got, want)
		}
	}
}

func newRing(t testing.TB, keys ...[]byte) lrs.Ring {
	t.Helper()
	ring, err := lrs.NewRing(keys, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

func decodeHex(t testing.TB, s string) []byte {
	t.Helper()
	value, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
