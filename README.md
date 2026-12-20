[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# crypto-lrs

Linkable ring signatures behind a small interface, with an LSAG adapter over DEDIS Kyber.

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D27) refer to it.

## Layout

| Path | Contents |
| --- | --- |
| `lrs.go` | `Scheme` interface: Sign, Verify (returns the linkage tag) and its contract |
| `ring.go` | Canonical ring: keys sorted by bytes, duplicates removed; `Encode` and its strict inverse `DecodeRing` |
| `scope.go` | Link-scope derivation from a domain tag and an id |
| `errors.go` | Sentinel errors shared by every scheme |
| `lsag/` | LSAG (Liu-Wei-Wong 2004) over `go.dedis.ch/kyber/v4/sign/anon` v4.0.2, pinned (D17) |
| `testdata/` | Deterministic known-answer vectors for rings of 1, 3 and 10 members |

This library knows nothing about anon-fb: the domain tags it is called with live
in anon-fb-protocol.

## Development

```sh
make init       # once per clone: install Go tools, enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make shellcheck # ShellCheck (native if installed, else Docker)
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
```

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
