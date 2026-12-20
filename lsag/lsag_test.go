package lsag_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"slices"
	"testing"

	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/sign/anon"
)

// orderTwo encodes (0, -1), the edwards25519 point of order 2.
var orderTwo = append(append([]byte{0xec}, bytes.Repeat([]byte{0xff}, 30)...), 0x7f)

// groupOrder is l, the order of the prime-order subgroup.
var groupOrder, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

func TestLinkabilityByRound(t *testing.T) {
	scheme := lsag.Scheme{}
	publicA, secretA := generateKey(t)
	publicB, secretB := generateKey(t)
	ring := newRing(t, publicB, publicA)
	firstRound, secondRound := testScope(1), testScope(2)
	sign := func(msg, scope, public, secret []byte) lrs.Tag {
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
	first := sign([]byte("first feedback"), firstRound, publicA, secretA)
	sameRound := sign([]byte("second feedback"), firstRound, publicA, secretA)
	otherRound := sign([]byte("first feedback"), secondRound, publicA, secretA)
	otherSigner := sign([]byte("first feedback"), firstRound, publicB, secretB)
	if !bytes.Equal(first, sameRound) || bytes.Equal(first, otherRound) || bytes.Equal(first, otherSigner) {
		t.Fatal("linkage tags did not distinguish signers and rounds as expected")
	}
}

func TestVerifyRejectsAlteredInput(t *testing.T) {
	scheme := lsag.Scheme{}
	ring, secrets := testRing(t, 3)
	msg, scope := []byte("feedback"), testScope(1)
	sig, err := scheme.Sign(msg, ring, scope, 1, secrets[1])
	if err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Clone(sig)
	flipped[40] ^= 1
	for _, tc := range []struct {
		name       string
		msg, scope []byte
		sig        []byte
	}{
		{"wrong message", []byte("changed"), scope, sig},
		{"wrong scope", msg, testScope(2), sig},
		{"flipped bit", msg, scope, flipped},
		{"truncated signature", msg, scope, sig[:len(sig)-1]},
		{"trailing byte", msg, scope, append(bytes.Clone(sig), 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tag, err := scheme.Verify(tc.msg, ring, tc.scope, tc.sig); tag != nil || !errors.Is(err, lrs.ErrInvalidSignature) {
				t.Fatalf("Verify = (%x, %v), want (nil, ErrInvalidSignature)", tag, err)
			}
		})
	}
	for _, scope := range [][]byte{nil, {}} {
		if _, err := scheme.Verify(msg, ring, scope, sig); !errors.Is(err, lrs.ErrEmptyScope) {
			t.Errorf("Verify with scope %#v returned %v, want ErrEmptyScope", scope, err)
		}
	}
}

func TestSignRejectsBadInput(t *testing.T) {
	scheme := lsag.Scheme{}
	ring, secrets := testRing(t, 2)
	_, outsider := generateKey(t)
	msg, scope := []byte("feedback"), testScope(1)
	for _, tc := range []struct {
		name   string
		scope  []byte
		signer int
		secret []byte
		want   error
	}{
		{"nil scope", nil, 0, secrets[0], lrs.ErrEmptyScope},
		{"empty scope", []byte{}, 0, secrets[0], lrs.ErrEmptyScope},
		{"signer not found", scope, -1, secrets[0], lrs.ErrNotMember},
		{"signer out of range", scope, 2, secrets[0], lrs.ErrNotMember},
		{"other member's index", scope, 1, secrets[0], lrs.ErrNotMember},
		{"key outside the ring", scope, 0, outsider, lrs.ErrNotMember},
		{"zero secret key", scope, 0, make([]byte, 32), lrs.ErrInvalidSecretKey},
		{"short secret key", scope, 0, secrets[0][:31], lrs.ErrInvalidSecretKey},
		{"non-canonical secret key", scope, 0, addGroupOrder(secrets[0]), lrs.ErrInvalidSecretKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if sig, err := scheme.Sign(msg, ring, tc.scope, tc.signer, tc.secret); sig != nil || !errors.Is(err, tc.want) {
				t.Fatalf("Sign = (%x, %v), want (nil, %v)", sig, err, tc.want)
			}
		})
	}
}

// TestRingSwap checks D19: a signature verifies only against the ring it was
// made over (spec, SR2).
func TestRingSwap(t *testing.T) {
	scheme := lsag.Scheme{}
	ring, secrets := testRing(t, 4)
	msg, scope := []byte("feedback"), testScope(1)
	sig, err := scheme.Sign(msg, ring, scope, 0, secrets[0])
	if err != nil {
		t.Fatal(err)
	}
	stranger, _ := generateKey(t)
	members := make([][]byte, ring.Len())
	for i := range members {
		members[i] = ring.Key(i)
	}
	for _, tc := range []struct {
		name string
		keys [][]byte
	}{
		{"member replaced", append(slices.Clone(members[:3]), stranger)},
		{"member added", append(slices.Clone(members), stranger)},
		{"member removed", members[:3]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := scheme.Verify(msg, newRing(t, tc.keys...), scope, sig); !errors.Is(err, lrs.ErrInvalidSignature) {
				t.Fatalf("Verify over a swapped ring returned %v, want ErrInvalidSignature", err)
			}
		})
	}
}

// TestOutsiderForgery checks FR3: a key outside R cannot sign for R, even by
// signing over a ring that adds it.
func TestOutsiderForgery(t *testing.T) {
	scheme := lsag.Scheme{}
	ring, _ := testRing(t, 3)
	outsiderPublic, outsiderSecret := generateKey(t)
	keys := [][]byte{outsiderPublic}
	for i := range ring.Len() {
		keys = append(keys, ring.Key(i))
	}
	widened := newRing(t, keys...)
	msg, scope := []byte("feedback"), testScope(1)
	sig, err := scheme.Sign(msg, widened, scope, widened.Index(outsiderPublic), outsiderSecret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scheme.Verify(msg, ring, scope, sig); !errors.Is(err, lrs.ErrInvalidSignature) {
		t.Fatalf("outsider's signature over R returned %v, want ErrInvalidSignature", err)
	}
}

// TestNonCanonicalScalarRejected: Kyber reads scalars without reducing them,
// so adding l to a response gives new bytes that Kyber accepts. Verify must
// not, because receipts and the staging digest hash the signature bytes.
func TestNonCanonicalScalarRejected(t *testing.T) {
	scheme := lsag.Scheme{}
	ring, secrets := testRing(t, 2)
	msg, scope := []byte("feedback"), testScope(1)
	sig, err := scheme.Sign(msg, ring, scope, 0, secrets[0])
	if err != nil {
		t.Fatal(err)
	}
	mauled := bytes.Clone(sig)
	copy(mauled[32:64], addGroupOrder(sig[32:64]))

	suite := edwards25519.NewBlakeSHA256Ed25519()
	if _, err := anon.Verify(suite, msg, kyberSet(t, ring), scope, mauled); err != nil {
		t.Fatalf("precondition: Kyber rejects s_0 + l (%v); this test no longer shows anything", err)
	}
	if _, err := scheme.Verify(msg, ring, scope, mauled); !errors.Is(err, lrs.ErrInvalidSignature) {
		t.Fatalf("Verify with s_0 + l returned %v, want ErrInvalidSignature", err)
	}
}

// TestTorsionTagRejected: a signer can add a point T of order 2 to its tag and
// retry until its challenge is even, which cancels T in the ring equation.
// Kyber then accepts a second tag for the same key, so one Participant could
// count as two authors (FR5). Verify must reject tags outside the subgroup.
func TestTorsionTagRejected(t *testing.T) {
	scheme := lsag.Scheme{}
	ring, secrets := testRing(t, 3)
	msg, scope := []byte("feedback"), testScope(1)
	suite := edwards25519.NewBlakeSHA256Ed25519()
	torsion := decodeKyberPoint(t, orderTwo)
	if !suite.Point().Add(torsion, torsion).Equal(suite.Point().Null()) {
		t.Fatal("orderTwo is not of order 2")
	}
	secret := suite.Scalar()
	if err := secret.UnmarshalBinary(secrets[1]); err != nil {
		t.Fatal(err)
	}

	forged := signWithTaggedTorsion(t, msg, kyberSet(t, ring), scope, 1, secret, torsion)
	honest, err := scheme.Sign(msg, ring, scope, 1, secrets[1])
	if err != nil {
		t.Fatal(err)
	}
	honestTag, err := scheme.Verify(msg, ring, scope, honest)
	if err != nil {
		t.Fatal(err)
	}
	forgedTag, err := anon.Verify(suite, msg, kyberSet(t, ring), scope, forged)
	if err != nil || bytes.Equal(forgedTag, honestTag) {
		t.Fatalf("precondition: Kyber returned (%x, %v), want a second valid tag; this test no longer shows anything", forgedTag, err)
	}
	if _, err := scheme.Verify(msg, ring, scope, forged); !errors.Is(err, lrs.ErrInvalidSignature) {
		t.Fatalf("Verify with a torsion tag returned %v, want ErrInvalidSignature", err)
	}
}

func TestInvalidRingKeysRejected(t *testing.T) {
	scheme := lsag.Scheme{}
	public, secret := generateKey(t)
	ring := newRing(t, public)
	msg, scope := []byte("feedback"), testScope(1)
	sig, err := scheme.Sign(msg, ring, scope, 0, secret)
	if err != nil {
		t.Fatal(err)
	}
	identity := make([]byte, lsag.PublicKeySize)
	identity[0] = 1
	suite := edwards25519.NewBlakeSHA256Ed25519()
	mixedOrder := marshal(t, suite.Point().Add(decodeKyberPoint(t, public), decodeKyberPoint(t, orderTwo)))
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"identity", identity},
		{"small order", orderTwo},
		{"mixed order", mixedOrder},
		{"not on the curve", offCurve(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := scheme.Verify(msg, newRing(t, tc.key), scope, sig); !errors.Is(err, lrs.ErrInvalidPublicKey) {
				t.Errorf("Verify returned %v, want ErrInvalidPublicKey", err)
			}
			mixed := newRing(t, public, tc.key)
			if _, err := scheme.Sign(msg, mixed, scope, mixed.Index(public), secret); !errors.Is(err, lrs.ErrInvalidPublicKey) {
				t.Errorf("Sign returned %v, want ErrInvalidPublicKey", err)
			}
		})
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

// TestSignatureSizeMatchesSignatures checks the size formula against real
// signatures over rings of 2 to 1000 members. The 1000-member ring is skipped
// with -short.
func TestSignatureSizeMatchesSignatures(t *testing.T) {
	scheme := lsag.Scheme{}
	msg, scope := []byte("feedback"), testScope(1)
	for _, n := range []int{2, 3, 16, 100, 1000} {
		if n > 100 && testing.Short() {
			continue
		}
		ring, secrets := testRing(t, n)
		signer := n / 2
		sig, err := scheme.Sign(msg, ring, scope, signer, secrets[signer])
		if err != nil {
			t.Fatalf("n=%d: Sign: %v", n, err)
		}
		if len(sig) != scheme.SignatureSize(n) {
			t.Errorf("n=%d: signature is %d bytes, SignatureSize says %d", n, len(sig), scheme.SignatureSize(n))
		}
		if _, err := scheme.Verify(msg, ring, scope, sig); err != nil {
			t.Errorf("n=%d: Verify: %v", n, err)
		}
	}
}

// signWithTaggedTorsion follows Kyber's anon.Sign step by step, but publishes
// x*H + torsion as the tag and retries until the signer's challenge is even.
func signWithTaggedTorsion(t *testing.T, msg []byte, set anon.Set, scope []byte, mine int, x kyber.Scalar, torsion kyber.Point) []byte {
	t.Helper()
	suite := edwards25519.NewBlakeSHA256Ed25519()
	n := len(set)
	linkBase := suite.Point().Pick(suite.XOF(scope))
	tag := suite.Point().Add(suite.Point().Mul(x, linkBase), torsion)
	challenge := func(pg, ph kyber.Point) kyber.Scalar {
		h := suite.XOF(msg)
		for _, b := range [][]byte{scope, marshal(t, tag), marshal(t, pg), marshal(t, ph)} {
			if _, err := h.Write(b); err != nil {
				t.Fatal(err)
			}
		}
		return suite.Scalar().Pick(h)
	}
	for range 128 {
		u := suite.Scalar().Pick(suite.RandomStream())
		c := make([]kyber.Scalar, n)
		s := make([]kyber.Scalar, n)
		c[(mine+1)%n] = challenge(suite.Point().Mul(u, nil), suite.Point().Mul(u, linkBase))
		for i := (mine + 1) % n; i != mine; i = (i + 1) % n {
			s[i] = suite.Scalar().Pick(suite.RandomStream())
			pg := suite.Point().Add(suite.Point().Mul(s[i], nil), suite.Point().Mul(c[i], set[i]))
			ph := suite.Point().Add(suite.Point().Mul(s[i], linkBase), suite.Point().Mul(c[i], tag))
			c[(i+1)%n] = challenge(pg, ph)
		}
		if marshal(t, c[mine])[0]&1 != 0 {
			continue // c*T vanishes only for even c
		}
		s[mine] = suite.Scalar().Sub(u, suite.Scalar().Mul(x, c[mine]))
		sig := marshal(t, c[0])
		for _, si := range s {
			sig = append(sig, marshal(t, si)...)
		}
		return append(sig, marshal(t, tag)...)
	}
	t.Fatal("no even challenge in 128 attempts")
	return nil
}

// addGroupOrder returns the little-endian scalar b + l, still 32 bytes long.
func addGroupOrder(b []byte) []byte {
	be := slices.Clone(b)
	slices.Reverse(be)
	sum := new(big.Int).Add(new(big.Int).SetBytes(be), groupOrder).FillBytes(make([]byte, 32))
	slices.Reverse(sum)
	return sum
}

func testRing(t *testing.T, n int) (lrs.Ring, [][]byte) {
	t.Helper()
	keys := make([][]byte, n)
	secrets := make(map[string][]byte, n)
	for i := range keys {
		public, secret := generateKey(t)
		keys[i] = public
		secrets[string(public)] = secret
	}
	ring := newRing(t, keys...)
	ordered := make([][]byte, ring.Len())
	for i := range ordered {
		ordered[i] = secrets[string(ring.Key(i))]
	}
	return ring, ordered
}

// testScope returns a link scope with a 16-byte id, shaped like a round's.
func testScope(id byte) []byte {
	rid := make([]byte, 16)
	rid[15] = id
	return lrs.Scope("test/link/v1", rid)
}

func generateKey(t *testing.T) (public, secret []byte) {
	t.Helper()
	public, secret, err := lsag.Scheme{}.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return public, secret
}

// offCurve returns the first encoding y = 2, 3, ... that has no curve point.
func offCurve(t *testing.T) []byte {
	t.Helper()
	for y := byte(2); y < 255; y++ {
		b := make([]byte, lsag.PublicKeySize)
		b[0] = y
		if edwards25519.NewBlakeSHA256Ed25519().Point().UnmarshalBinary(b) != nil {
			return b
		}
	}
	t.Fatal("no off-curve encoding found")
	return nil
}

func decodeKyberPoint(t *testing.T, b []byte) kyber.Point {
	t.Helper()
	p := edwards25519.NewBlakeSHA256Ed25519().Point()
	if err := p.UnmarshalBinary(b); err != nil {
		t.Fatal(err)
	}
	return p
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
