// Package lsag implements lrs.Scheme with the Linkable Spontaneous Anonymous
// Group signature of Liu, Wei and Wong (2004), using the edwards25519 suite of
// go.dedis.ch/kyber/v4/sign/anon, pinned at v4.0.2 (D17).
//
// The scheme always produces linkable signatures and refuses an empty link
// scope (lrs.ErrEmptyScope). Use a distinct scope for each feedback round.
//
// Kyber departs from the paper in one place: its challenge hash takes the link
// scope where Liu, Wei and Wong hash the list of ring keys, and the link base
// point is derived from the scope, not from the ring. The ring is still bound:
// every key enters the challenge chain, so a signature made over one ring does
// not verify over another. A cyclic shift of the ring would verify, but
// lrs.Ring has one canonical order, so a shifted ring cannot be expressed.
//
// Kyber's decoders accept non-reduced scalars, non-canonical point encodings
// and points outside the prime-order subgroup. This package rejects all three
// before calling Kyber: otherwise anyone could re-encode a valid signature into
// new bytes, and a signer could present several linkage tags in one scope.
package lsag

import (
	"bytes"
	"fmt"
	"math"

	lrs "github.com/radix54/crypto-lrs"
	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/sign/anon"
)

// ID is the crypto-lrs suite identifier of LSAG over edwards25519.
const ID lrs.SuiteID = 0x0001

// PublicKeySize is the size of an encoded edwards25519 point.
const PublicKeySize = 32

const scalarSize = 32

// Scheme is the LSAG implementation of lrs.Scheme.
type Scheme struct{}

var _ lrs.Scheme = Scheme{}

// ID implements lrs.Scheme.
func (Scheme) ID() lrs.SuiteID { return ID }

// GenerateKey implements lrs.Scheme. The secret scalar is erased before it
// returns; only the encoded secret key handed to the caller remains.
func (Scheme) GenerateKey() (publicKey, secretKey []byte, err error) {
	suite := edwards25519.NewBlakeSHA256Ed25519()
	random := suite.RandomStream()
	secret := suite.Scalar().Pick(random)
	defer secret.Zero()
	for zero := suite.Scalar().Zero(); secret.Equal(zero); {
		secret.Pick(random)
	}
	publicKey, err = suite.Point().Mul(secret, nil).MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("lsag: encode public key: %w", err)
	}
	secretKey, err = secret.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("lsag: encode secret key: %w", err)
	}
	return publicKey, secretKey, nil
}

// Sign implements lrs.Scheme. It decodes secretKey into a scalar of its own and
// erases that scalar before it returns; it never writes to secretKey.
func (s Scheme) Sign(msg []byte, ring lrs.Ring, scope []byte, signer int, secretKey []byte) ([]byte, error) {
	if ring.Len() == 0 {
		return nil, lrs.ErrEmptyRing
	}
	if signer < 0 || signer >= ring.Len() {
		return nil, lrs.ErrNotMember
	}
	if len(scope) == 0 {
		return nil, lrs.ErrEmptyScope
	}

	suite := edwards25519.NewBlakeSHA256Ed25519()
	secret := suite.Scalar().(canonicalScalar)
	defer secret.Zero()
	if len(secretKey) != scalarSize || !secret.IsCanonical(secretKey) {
		return nil, lrs.ErrInvalidSecretKey
	}
	if err := secret.UnmarshalBinary(secretKey); err != nil || secret.Equal(suite.Scalar().Zero()) {
		return nil, lrs.ErrInvalidSecretKey
	}
	set, err := decodeRing(suite, ring)
	if err != nil {
		return nil, err
	}
	if !suite.Point().Mul(secret, nil).Equal(set[signer]) {
		return nil, lrs.ErrNotMember
	}

	// scope is non-empty, so Kyber produces a linkable signature.
	sig := anon.Sign(suite, msg, set, scope, signer, secret)
	if len(sig) != s.SignatureSize(ring.Len()) {
		return nil, fmt.Errorf("lsag: unexpected encoded signature size %d", len(sig))
	}
	return sig, nil
}

// Verify implements lrs.Scheme.
func (s Scheme) Verify(msg []byte, ring lrs.Ring, scope []byte, sig []byte) (lrs.Tag, error) {
	if ring.Len() == 0 {
		return nil, lrs.ErrEmptyRing
	}
	if len(scope) == 0 {
		return nil, lrs.ErrEmptyScope
	}
	if len(sig) != s.SignatureSize(ring.Len()) {
		return nil, lrs.ErrInvalidSignature
	}

	suite := edwards25519.NewBlakeSHA256Ed25519()
	scalar := suite.Scalar().(canonicalScalar)
	tagOffset := len(sig) - PublicKeySize
	for offset := 0; offset < tagOffset; offset += scalarSize {
		if !scalar.IsCanonical(sig[offset : offset+scalarSize]) {
			return nil, lrs.ErrInvalidSignature
		}
	}
	if _, err := decodePoint(suite, sig[tagOffset:]); err != nil {
		return nil, fmt.Errorf("%w: malformed linkage tag", lrs.ErrInvalidSignature)
	}
	set, err := decodeRing(suite, ring)
	if err != nil {
		return nil, err
	}
	tag, err := anon.Verify(suite, msg, set, scope, sig)
	if err != nil {
		// Every encoding was checked above, so only the ring equation can fail.
		return nil, fmt.Errorf("%w: ring equation does not close", lrs.ErrInvalidSignature)
	}
	return tag, nil
}

// PublicKeySize implements lrs.Scheme.
func (Scheme) PublicKeySize() int { return PublicKeySize }

// SignatureSize returns the size of the initial challenge, one response per ring
// member, and the linkage tag. It returns -1 for an invalid or overflowing size.
func (Scheme) SignatureSize(n int) int {
	if n <= 0 || n > (math.MaxInt-PublicKeySize)/scalarSize-1 {
		return -1
	}
	return (n+1)*scalarSize + PublicKeySize
}

// The pinned Edwards25519 suite exposes canonical encoding checks on its scalars.
type canonicalScalar interface {
	kyber.Scalar
	IsCanonical([]byte) bool
}

func decodeRing(suite *edwards25519.SuiteEd25519, ring lrs.Ring) (anon.Set, error) {
	set := make(anon.Set, ring.Len())
	for i := range set {
		key := ring.Key(i)
		if len(key) != PublicKeySize {
			return nil, fmt.Errorf("lsag: ring member %d: %w", i, lrs.ErrKeySize)
		}
		point, err := decodePoint(suite, key)
		if err != nil {
			return nil, fmt.Errorf("lsag: ring member %d: %w", i, err)
		}
		set[i] = point
	}
	return set, nil
}

func decodePoint(suite *edwards25519.SuiteEd25519, encoded []byte) (kyber.Point, error) {
	point := suite.Point()
	if err := point.UnmarshalBinary(encoded); err != nil {
		return nil, lrs.ErrInvalidPublicKey
	}
	canonical, err := point.MarshalBinary()
	if err != nil || !bytes.Equal(encoded, canonical) || point.Equal(suite.Point().Null()) {
		return nil, lrs.ErrInvalidPublicKey
	}
	// In the prime-order subgroup, multiplying by its order minus one equals negation.
	minusOne := suite.Scalar().Neg(suite.Scalar().One())
	if !suite.Point().Mul(minusOne, point).Equal(suite.Point().Neg(point)) {
		return nil, lrs.ErrInvalidPublicKey
	}
	return point, nil
}
