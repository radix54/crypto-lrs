package lsag_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"testing"

	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

func TestKyberKnownAnswer(t *testing.T) {
	data, err := os.ReadFile("../testdata/lsag-v4.0.2.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		PublicKeys []string
		SecretKey  string
		Signer     int
		Message    string
		Scope      string
		Signature  string
		Tag        string
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	keys := make([][]byte, len(vector.PublicKeys))
	for i, key := range vector.PublicKeys {
		keys[i] = decodeHex(t, key)
	}
	ring := newRing(t, keys...)
	scheme := lsag.Scheme{}
	msg, scope := []byte(vector.Message), []byte(vector.Scope)
	wantTag := decodeHex(t, vector.Tag)
	knownSignature := decodeHex(t, vector.Signature)
	if got := scheme.SignatureSize(ring.Len()); got != len(knownSignature) {
		t.Fatalf("SignatureSize = %d, want %d", got, len(knownSignature))
	}
	generatedSignature, err := scheme.Sign(msg, ring, scope, vector.Signer, decodeHex(t, vector.SecretKey))
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range [][]byte{knownSignature, generatedSignature} {
		tag, err := scheme.Verify(msg, ring, scope, sig)
		if err != nil || !bytes.Equal(tag, wantTag) {
			t.Fatalf("Verify = (%x, %v), want (%x, nil)", tag, err, wantTag)
		}
	}
}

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
	msg := []byte("feedback")
	sig, err := scheme.Sign(msg, ring, nil, 0, secret)
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := scheme.Verify(msg, ring, []byte{}, sig); err != nil || len(tag) != lsag.PublicKeySize {
		t.Fatalf("Verify with empty scope returned tag length %d and error %v", len(tag), err)
	}
	for _, tc := range []struct {
		name  string
		msg   []byte
		scope []byte
		sig   []byte
	}{
		{"wrong message", []byte("changed"), nil, sig},
		{"wrong scope", msg, []byte("second round"), sig},
		{"truncated signature", msg, nil, sig[:len(sig)-1]},
		{"trailing byte", msg, nil, append(bytes.Clone(sig), 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tag, err := scheme.Verify(tc.msg, ring, tc.scope, tc.sig); tag != nil || !errors.Is(err, lrs.ErrInvalidSignature) {
				t.Fatalf("Verify = (%x, %v), want (nil, ErrInvalidSignature)", tag, err)
			}
		})
	}
	identity := make([]byte, lsag.PublicKeySize)
	identity[0] = 1
	if _, err := scheme.Verify(msg, newRing(t, identity), nil, sig); !errors.Is(err, lrs.ErrInvalidPublicKey) {
		t.Errorf("Verify with identity public key returned %v", err)
	}
	if _, err := scheme.Sign(msg, ring, nil, 0, make([]byte, len(secret))); !errors.Is(err, lrs.ErrInvalidSecretKey) {
		t.Errorf("Sign with zero secret key returned %v", err)
	}
	otherPublic, _, err := scheme.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scheme.Sign(msg, newRing(t, otherPublic), nil, 0, secret); !errors.Is(err, lrs.ErrNotMember) {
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

func newRing(t *testing.T, keys ...[]byte) lrs.Ring {
	t.Helper()
	ring, err := lrs.NewRing(keys, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	value, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
