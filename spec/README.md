# PQL spec v0

The source of truth for bytes. Every SDK in `packages/` must match these files byte for byte; a
mismatch is fixed here first, then in the SDK (L04). Everything under `spec/` is a sensitive path:
changes need a human reviewer.

| File | Defines |
|---|---|
| [envelope.md](envelope.md) | `PQL1` sealed envelope, `PQLG` detached signature, text forms, open/verify failure rules, the test-only hook |
| [suites.md](suites.md) | Suite ids (PQL-DEFAULT `0x0001`, PQL-HIGH `0x0002`, PQL-CNSA `0x0003`, PQL-LEGACY `0x00FF`), X-Wing, composite ML-DSA-65+Ed25519, engines |
| [keyset.md](keyset.md) | Purposes, key ids, statuses, keyset JSON |
| [tokens.md](tokens.md) | ML-DSA-65 JWS tokens, check rules, reference-mode cookies |
| [limits.md](limits.md) | Maximum sizes of every untrusted input, enforced identically by every SDK and the CLI |
| [vectors/](vectors/README.md) | Test vectors and the reference checker |
