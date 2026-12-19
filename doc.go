// Package lrs defines linkable ring signatures (LRS) behind a small interface.
//
// A linkable ring signature proves that the signer holds one of the secret keys
// of a ring without revealing which. Two signatures made with the same link
// scope by the same key carry the same linkage tag; tags from different scopes
// cannot be linked. Implementations live in subpackages, such as lsag.
package lrs
