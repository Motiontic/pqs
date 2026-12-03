# PQS v0 test vectors

All keys here are **public test keys** derived from fixed labels (`SHA-256/512("PQS1 test vector seed " || label)`).
They are not secrets and must never be used outside tests.

| File | Contents | SDK must |
|---|---|---|
| `keys.json` | seal-a, seal-b, sign-a, sign-b, token-a: seed, public key, kid, X-Wing intermediates | derive `public` and `kid` from `seed` exactly |
| `seal.json` | 5 envelopes (0 B to 1 KiB) with the test-hook inputs and intermediates | `open` → plaintext; `seal` with the hook → identical envelope and text form |
| `seal-negative.json` | bit flips in every field, wrong suites/version, truncations, trailing bytes, kid swap, wrong key, wrong purpose, bad text forms | fail `open` with the single open error |
| `sign.json` | 3 composite signatures with `M'` | `verify` succeeds; `M'` matches; own `sign` output verifies |
| `sign-negative.json` | bit flips per half, stripped halves, mixed-key halves, wrong suites, truncations, kid swap, wrong key | fail `verify` |
| `tokens.json` | one valid ML-DSA-65 JWS at a fixed `now`, plus negatives | `check` returns the claims / fails |

Each negative vector names the keyset labels to load. ML-KEM encapsulation and ML-DSA signing take
engine randomness, so the vectors **record** them; they are fixed by being committed, not by being
regenerated.

## Checking

    make vectors

runs `node spec/vectors/ref/check.mjs` (reference composition on `node:crypto`) and, when Go is
installed, `spec/vectors/check-go` (independent Go-stdlib check of keys + the seal half). Both must
report 0 failures.

## Regenerating

    node spec/vectors/ref/generate.mjs --write

Only when the spec changes. It replaces every ciphertext and signature; that is a wire-format change
and needs a human reviewer.
