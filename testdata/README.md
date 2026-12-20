`lsag-v4.0.2.json` holds known-answer vectors for LSAG over Kyber v4.0.2
`sign/anon`, as a JSON array. Each vector gives the ring's public keys in
canonical order, the signer's secret key and index in that order, the message,
the link scope, the signature and the linkage tag. Ring members' secret keys are
small test scalars (2, 3, 4, ...).

`Seed` keys a BLAKE2xb stream that replaces crypto/rand while signing, so
Kyber's signing is deterministic: `TestVectors` signs again and requires the
same bytes, then checks `Verify` and `SignatureSize`. The vectors cover rings of
1, 3 and 10 members; the first one is the original crypto-lrs vector.

Regenerate the file, for example after a reviewed Kyber upgrade (D17), with:

```sh
go test ./lsag -run TestVectors -update
```
