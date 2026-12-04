# REVIEW.md

What gstack-loops' reviewer should care about in this repo. It reads this file on every review,
headless or in `/gloop-build`. Keep it short. When the same finding keeps coming back, add a line
here (or a lint rule) rather than paying for another review cycle.

## What failure looks like here
- PQL must never implement crypto math. Only `node:crypto`, pyca `cryptography` >= 47 and the Go stdlib (`crypto/mlkem`, `crypto/mldsa`) may do primitives. Composition (X-Wing combiner, composite ML-DSA-65+Ed25519, HKDF, AEAD) must match `spec/` byte for byte.
- Envelope bytes are a wire format: any change to `spec/` or to code that builds or parses `PQL1` envelopes, the X-Wing combiner or composite signatures is a breaking change and needs a human.
- Open/verify must fail closed: wrong suite, truncation, bit flips and bad commitments are errors, never partial plaintext.
- No keys, tokens, seeds or real data committed. Test keys are generated in the sandbox; deterministic vectors use the test-only hook only.
- A loop edits only the folders its SPEC lists under "Owns".

## Do not nitpick
- Formatting and naming the linter or formatter already enforces.
- Style preferences with no effect on behavior.

## Ignore
<!-- Paths the reviewer should skip. -->
- Generated files, lockfiles, vendored code.

## How to report
- Every finding names a file and a line. Never guess a filename.
- Start with a summary that gives the count, or says exactly "no issues".
