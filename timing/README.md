# Timing tests and ACVP vectors (L11)

`make timing` (`scripts/ci/timing.sh`, part of `make ci`) runs both.

## Timing (`timing/ts`, `timing/py`, `timing/go`)

A dudect-style test (Reparaz, Balasch, Verbauwhede, "Dude, is my code constant time?", 2017): an
operation runs on two input classes in random interleaved order, the slowest 20% of samples are
cropped, and Welch's t compares the classes. `|t| > 10` is a confident leak. Each constant-time
claim gets 3 attempts so one noisy run on a shared CI box does not fail the build; a real leak fails
all three.

| Test | Class A | Class B | Why |
|---|---|---|---|
| positive control | early-exit compare, first byte differs | last byte differs | **must** be flagged, or the harness is too noisy to mean anything |
| commitment compare | `timingSafeEqual` / `hmac.compare_digest` / `subtle.ConstantTimeCompare` on 32 bytes, first byte differs | last byte differs | the compare `open` uses for the key commitment |
| open, commitment | envelope with the commitment wrong in its first byte | last byte | no early exit in the open path |
| open, KEM vs commitment | ML-KEM ciphertext corrupted (implicit rejection) | commitment corrupted | both fail at the commitment; equal time means no decapsulation oracle |
| parse text | `pqs1.` text of random bytes | of low-entropy bytes, same length | the base64url parser also decodes secret seeds from keyset files |

The open tests run for PQS-DEFAULT, PQS-HIGH and PQS-CNSA. Each test prints its t values.

**Finding (fixed in this loop):** the Go parse-text test measured t ≈ 190. PQS's own base64url
alphabet pre-check in `packages/go/internal/core/b64.go` was a short-circuit chain of range
comparisons, so decode time depended on the character mix of the input, secret seeds included. It is
now branch-free arithmetic; t is now typically 2–6. The residue comes from `encoding/base64`'s
table-driven decoder (a cache effect of the standard library), which stays below the threshold.

## ACVP (`timing/acvp`)

`acvp-subset.json` is a small subset of the public NIST ACVP vectors, vendored so CI never fetches at
build time. Source: <https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files>
(`ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203`, `ML-DSA-keyGen-FIPS204`,
`ML-DSA-sigVer-FIPS204`, `internalProjection.json`, fetched 2026-12-04). Parameter sets: ML-KEM-768,
ML-KEM-1024, ML-DSA-65, ML-DSA-87 (the ones PQS uses).

| Check | Node `node:crypto` (`acvp.test.mjs`) | pyca `cryptography` (`test_acvp.py`) | Go stdlib (`timing/go/acvp_test.go`) |
|---|---|---|---|
| ML-KEM keyGen: `d‖z` → `ek` | yes | yes | yes |
| ML-KEM encapsulationKeyCheck (valid / invalid `ek`) | yes | yes | yes |
| ML-KEM decapsulation: expanded `dk`, `c` → `k` (incl. implicit rejection) | yes (`dk` as PKCS#8 `expandedKey`) | **gap**: imports seeds only | **gap**: imports seeds only |
| ML-KEM encapsulation: `ek`, `m` → `c`, `k` | **gap**: no derandomized encapsulate | **gap** | **gap** |
| ML-KEM encapsulation round trip to the ACVP keys | yes (ACVP `dk` decapsulates) | yes (key from `d‖z`) | yes (key from `d‖z`) |
| ML-DSA keyGen: seed → `pk` | yes | yes | yes |
| ML-DSA sigVer, external interface, pure, with context | yes | yes | yes |

Not covered anywhere: ML-DSA sigGen (engines sign hedged, no deterministic `rnd` input exposed),
the internal / external-μ interfaces and HashML-DSA (PQS uses pure ML-DSA only). The gaps are
engine API limits; PQS does not hand-roll a primitive to close them. PQS's own compositions are
covered byte for byte by `spec/vectors` instead.
