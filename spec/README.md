# PQS spec v0

The source of truth for bytes. Every SDK in `packages/` must match these files byte for byte; a
mismatch is fixed here first, then in the SDK (L04). Everything under `spec/` is a sensitive path:
changes need a human reviewer.

| File | Defines |
|---|---|
| [envelope.md](envelope.md) | `PQS1` sealed envelope, `PQSG` detached signature, text forms, open/verify failure rules, the test-only hook |
| [suites.md](suites.md) | Suite ids (PQS-DEFAULT `0x0001`, PQS-HIGH `0x0002`, PQS-CNSA `0x0003`, PQS-LEGACY `0x00FF`), X-Wing, composite ML-DSA-65+Ed25519, engines |
| [keyset.md](keyset.md) | Purposes, key ids, statuses, keyset JSON |
| [tokens.md](tokens.md) | ML-DSA-65 JWS tokens, check rules, reference-mode cookies |
| [vectors/](vectors/README.md) | Test vectors and the reference checker |
