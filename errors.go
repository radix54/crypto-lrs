package lrs

import "errors"

var (
	// ErrInvalidSignature means the signature does not verify.
	ErrInvalidSignature = errors.New("lrs: invalid signature")
	// ErrEmptyRing means a ring has no members.
	ErrEmptyRing = errors.New("lrs: empty ring")
	// ErrRingEncoding means encoded ring bytes are malformed or not canonical.
	ErrRingEncoding = errors.New("lrs: malformed ring encoding")
	// ErrEmptyScope means a link scope is empty. An empty scope would link
	// signatures across every context, so schemes refuse it.
	ErrEmptyScope = errors.New("lrs: empty link scope")
	// ErrKeySize means a public key has the wrong encoded size.
	ErrKeySize = errors.New("lrs: public key has the wrong size")
	// ErrInvalidPublicKey means a public key is malformed or invalid for the scheme.
	ErrInvalidPublicKey = errors.New("lrs: invalid public key")
	// ErrInvalidSecretKey means a secret key is malformed or invalid for the scheme.
	ErrInvalidSecretKey = errors.New("lrs: invalid secret key")
	// ErrNotMember means the signer's key is not in the ring.
	ErrNotMember = errors.New("lrs: key is not a ring member")
)
