package lrs

import "errors"

var (
	// ErrNotImplemented is returned by scaffolding that is not written yet.
	ErrNotImplemented = errors.New("lrs: not implemented")
	// ErrInvalidSignature means the signature does not verify.
	ErrInvalidSignature = errors.New("lrs: invalid signature")
	// ErrEmptyRing means a ring has no members.
	ErrEmptyRing = errors.New("lrs: empty ring")
	// ErrKeySize means a public key has the wrong encoded size.
	ErrKeySize = errors.New("lrs: public key has the wrong size")
	// ErrInvalidPublicKey means a public key is malformed or invalid for the scheme.
	ErrInvalidPublicKey = errors.New("lrs: invalid public key")
	// ErrInvalidSecretKey means a secret key is malformed or invalid for the scheme.
	ErrInvalidSecretKey = errors.New("lrs: invalid secret key")
	// ErrNotMember means the signer's key is not in the ring.
	ErrNotMember = errors.New("lrs: key is not a ring member")
)
