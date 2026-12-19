// Package lsag implements lrs.Scheme with the Linkable Spontaneous Anonymous
// Group signature of Liu, Wei and Wong (2004), using the edwards25519 suite of
// go.dedis.ch/kyber/v4/sign/anon, pinned at v4.0.2 (D17).
//
// The Kyber dependency is added when the adapter is written; the module proxy
// must be reachable for that.
package lsag

import lrs "github.com/radix54/crypto-lrs"

// ID is the suite identifier of LSAG over edwards25519.
const ID lrs.SuiteID = 0x0001

// PublicKeySize is the size of an encoded edwards25519 point.
const PublicKeySize = 32

// Scheme is the LSAG implementation of lrs.Scheme.
type Scheme struct{}

var _ lrs.Scheme = Scheme{}

// ID implements lrs.Scheme.
func (Scheme) ID() lrs.SuiteID { return ID }

// GenerateKey implements lrs.Scheme.
func (Scheme) GenerateKey() (publicKey, secretKey []byte, err error) {
	return nil, nil, lrs.ErrNotImplemented
}

// Sign implements lrs.Scheme.
func (Scheme) Sign(msg []byte, ring lrs.Ring, scope []byte, signer int, secretKey []byte) ([]byte, error) {
	return nil, lrs.ErrNotImplemented
}

// Verify implements lrs.Scheme.
func (Scheme) Verify(msg []byte, ring lrs.Ring, scope []byte, sig []byte) (lrs.Tag, error) {
	return nil, lrs.ErrNotImplemented
}

// PublicKeySize implements lrs.Scheme.
func (Scheme) PublicKeySize() int { return PublicKeySize }

// SignatureSize implements lrs.Scheme. The exact formula is pinned by a test
// vector once the adapter exists.
func (Scheme) SignatureSize(n int) int { return -1 }
