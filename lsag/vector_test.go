package lsag_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"

	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/sign/anon"
	"go.dedis.ch/kyber/v4/xof/blake2xb"
)

var update = flag.Bool("update", false, "regenerate "+vectorFile)

const vectorFile = "../testdata/lsag-v4.0.2.json"

// vector is one known-answer test. PublicKeys are in canonical ring order and
// Signer indexes them. Seed keys the BLAKE2xb stream that replaces crypto/rand,
// so Kyber's signing is deterministic and its output can be compared byte for byte.
type vector struct {
	PublicKeys []string
	SecretKey  string
	Signer     int
	Message    string
	Scope      string
	Seed       string
	Signature  string
	Tag        string
}

// vectorInputs define the vectors. Ring members' secret keys are small test
// scalars; the first entry reproduces the original crypto-lrs vector.
var vectorInputs = []struct {
	ringSecrets  []int64
	signerSecret int64
	message      string
	scope        string
	seed         string
}{
	{[]int64{2, 3, 4}, 3, "encrypted feedback", "anon-fb/round/vector-1", "crypto-lrs test vector"},
	{[]int64{2}, 2, "single member", "test/link/v1/vector-2", "crypto-lrs test vector 2"},
	{[]int64{2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, 7, "ten members", "test/link/v1/vector-3", "crypto-lrs test vector 3"},
}

// TestVectors re-signs every vector with its seeded stream and requires the
// stored bytes, so a change in Kyber's signing or verification fails here (D17).
// Run with -update to regenerate the file.
func TestVectors(t *testing.T) {
	if *update {
		writeVectors(t)
	}
	scheme := lsag.Scheme{}
	for i, v := range loadVectors(t) {
		ring := newRing(t, decodeHexes(t, v.PublicKeys)...)
		for j, key := range v.PublicKeys {
			if hex.EncodeToString(ring.Key(j)) != key {
				t.Fatalf("vector %d: public keys are not in canonical ring order", i)
			}
		}
		msg, scope := []byte(v.Message), []byte(v.Scope)
		secret, wantSig, wantTag := decodeHex(t, v.SecretKey), decodeHex(t, v.Signature), decodeHex(t, v.Tag)

		if got := scheme.SignatureSize(ring.Len()); got != len(wantSig) {
			t.Errorf("vector %d: SignatureSize(%d) = %d, want %d", i, ring.Len(), got, len(wantSig))
		}
		if got := deterministicSign(t, msg, ring, scope, v.Signer, secret, v.Seed); !bytes.Equal(got, wantSig) {
			t.Errorf("vector %d: Kyber signs differently:\n got %x\nwant %x", i, got, wantSig)
		}
		fresh, err := scheme.Sign(msg, ring, scope, v.Signer, secret)
		if err != nil {
			t.Fatalf("vector %d: Sign: %v", i, err)
		}
		for _, sig := range [][]byte{wantSig, fresh} {
			tag, err := scheme.Verify(msg, ring, scope, sig)
			if err != nil || !bytes.Equal(tag, wantTag) {
				t.Errorf("vector %d: Verify = (%x, %v), want (%x, nil)", i, tag, err, wantTag)
			}
		}
	}
}

// deterministicSign calls Kyber directly with a seeded random stream.
func deterministicSign(t *testing.T, msg []byte, ring lrs.Ring, scope []byte, signer int, secretKey []byte, seed string) []byte {
	t.Helper()
	suite := edwards25519.NewBlakeSHA256Ed25519WithRand(blake2xb.New([]byte(seed)))
	secret := suite.Scalar()
	if err := secret.UnmarshalBinary(secretKey); err != nil {
		t.Fatal(err)
	}
	return anon.Sign(suite, msg, kyberSet(t, ring), scope, signer, secret)
}

func writeVectors(t *testing.T) {
	t.Helper()
	suite := edwards25519.NewBlakeSHA256Ed25519()
	vectors := make([]vector, 0, len(vectorInputs))
	for _, in := range vectorInputs {
		keys := make([][]byte, len(in.ringSecrets))
		for i, s := range in.ringSecrets {
			keys[i] = marshal(t, suite.Point().Mul(suite.Scalar().SetInt64(s), nil))
		}
		ring := newRing(t, keys...)
		secret := marshal(t, suite.Scalar().SetInt64(in.signerSecret))
		signer := ring.Index(marshal(t, suite.Point().Mul(suite.Scalar().SetInt64(in.signerSecret), nil)))
		msg, scope := []byte(in.message), []byte(in.scope)
		sig := deterministicSign(t, msg, ring, scope, signer, secret, in.seed)
		tag, err := lsag.Scheme{}.Verify(msg, ring, scope, sig)
		if err != nil {
			t.Fatal(err)
		}
		v := vector{
			SecretKey: hex.EncodeToString(secret),
			Signer:    signer,
			Message:   in.message,
			Scope:     in.scope,
			Seed:      in.seed,
			Signature: hex.EncodeToString(sig),
			Tag:       hex.EncodeToString(tag),
		}
		for i := range ring.Len() {
			v.PublicKeys = append(v.PublicKeys, hex.EncodeToString(ring.Key(i)))
		}
		vectors = append(vectors, v)
	}
	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorFile, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadVectors(t testing.TB) []vector {
	t.Helper()
	data, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var vectors []vector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Fatal("no test vectors")
	}
	return vectors
}

// kyberSet decodes a ring for direct calls to Kyber.
func kyberSet(t testing.TB, ring lrs.Ring) anon.Set {
	t.Helper()
	suite := edwards25519.NewBlakeSHA256Ed25519()
	set := make(anon.Set, ring.Len())
	for i := range set {
		set[i] = suite.Point()
		if err := set[i].UnmarshalBinary(ring.Key(i)); err != nil {
			t.Fatal(err)
		}
	}
	return set
}

func marshal(t testing.TB, v interface{ MarshalBinary() ([]byte, error) }) []byte {
	t.Helper()
	b, err := v.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeHexes(t testing.TB, ss []string) [][]byte {
	t.Helper()
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = decodeHex(t, s)
	}
	return out
}
