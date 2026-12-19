package lrs

// Scope derives a link scope from a domain tag and an identifier, such as a
// round id. Signatures are linkable only within one scope.
func Scope(domain string, id []byte) []byte {
	out := make([]byte, 0, len(domain)+len(id))
	out = append(out, domain...)
	return append(out, id...)
}
