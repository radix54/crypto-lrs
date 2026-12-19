package lrs

// SuiteID identifies a concrete scheme and its parameters, for crypto-agility.
type SuiteID uint16

// Tag is the linkage tag that Verify returns. Equal tags within one scope mean
// the same signer.
type Tag []byte

// Scheme is a linkable ring signature scheme. Implementations must be safe for
// concurrent use and must not keep references to their arguments.
type Scheme interface {
	// ID returns the scheme's suite identifier.
	ID() SuiteID

	// GenerateKey returns a new keypair drawn from crypto/rand.
	GenerateKey() (publicKey, secretKey []byte, err error)

	// Sign signs msg over ring as the member at index signer, linkable within scope.
	Sign(msg []byte, ring Ring, scope []byte, signer int, secretKey []byte) ([]byte, error)

	// Verify checks sig over msg and ring within scope and returns the linkage tag.
	Verify(msg []byte, ring Ring, scope []byte, sig []byte) (Tag, error)

	// PublicKeySize is the encoded size of a public key in bytes.
	PublicKeySize() int

	// SignatureSize is the encoded size of a signature over a ring of n members.
	SignatureSize(n int) int
}
