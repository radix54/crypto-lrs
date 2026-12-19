package lrs

import (
	"bytes"
	"encoding/binary"
	"slices"
)

// Ring is a canonical anonymity set: public keys sorted by their encoded bytes,
// without duplicates. The zero value is an empty ring.
type Ring struct {
	keys [][]byte
}

// NewRing copies keys, checks that each is keySize bytes long, sorts them with
// bytes.Compare and removes duplicates, so every party derives the same ring
// from the same set of keys.
func NewRing(keys [][]byte, keySize int) (Ring, error) {
	if len(keys) == 0 {
		return Ring{}, ErrEmptyRing
	}
	out := make([][]byte, 0, len(keys))
	for _, k := range keys {
		if len(k) != keySize {
			return Ring{}, ErrKeySize
		}
		out = append(out, bytes.Clone(k))
	}
	slices.SortFunc(out, bytes.Compare)
	out = slices.CompactFunc(out, bytes.Equal)
	return Ring{keys: out}, nil
}

// Len returns the number of members.
func (r Ring) Len() int { return len(r.keys) }

// Key returns a copy of the i-th public key.
func (r Ring) Key(i int) []byte { return bytes.Clone(r.keys[i]) }

// Index returns the position of pk in the ring, or -1 if pk is not a member.
func (r Ring) Index(pk []byte) int {
	i, found := slices.BinarySearchFunc(r.keys, pk, bytes.Compare)
	if !found {
		return -1
	}
	return i
}

// Encode returns u32(n) followed by the n keys, in ring order.
func (r Ring) Encode() []byte {
	size := 4
	for _, k := range r.keys {
		size += len(k)
	}
	out := make([]byte, 4, size)
	binary.BigEndian.PutUint32(out, uint32(len(r.keys))) //nolint:gosec // ring sizes fit in 32 bits
	for _, k := range r.keys {
		out = append(out, k...)
	}
	return out
}
