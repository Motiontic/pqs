# Wycheproof vectors

Test vectors from [C2SP/wycheproof](https://github.com/C2SP/wycheproof) (`testvectors_v1`), vendored
gzipped so CI never needs the network. Each test group goes through PQL's own wrapper where one
exists (ML-KEM and X-Wing encaps/decaps, key imports, the Ed25519 small-order check, and in Python
the legacy JWT verify), so a wrong flag, encoding or check there fails the test. Where PQL inlines the engine call
inside a larger function (the composite signature halves, AES-GCM in seal, the HKDF key schedule,
ML-DSA-44 with the webhook context), the runner repeats the call with PQL's algorithm and parameters
and the vector's own context. That tests the engine, not PQL's copy of the call; PQL's composed
calls are pinned by `spec/vectors` and the three-SDK conformance matrix. PQL implements no primitive math, and neither do the
runners.

## What is vendored

23 files, pinned to upstream commit `c0cfeee0654850a5f407628a00381e6e685227cd` (see `MANIFEST.json`,
which records the commit and the SHA-256 of each *uncompressed* file):

- ML-KEM-768 / 1024: `mlkem_*_test`, `_encaps_test`, `_keygen_seed_test`, `_semi_expanded_decaps_test`
- ML-DSA-44 / 65 / 87: `mldsa_*_verify_test`
- `x25519_test`, `ed25519_test`, `aes_gcm_test`, `ecdh_secp384r1_test`
- `ecdsa_secp384r1_sha512_p1363_test`, `ecdsa_secp256r1_sha256_p1363_test`
- `hkdf_sha256_test`, `hkdf_sha384_test`
- `rsa_signature_{2048,3072,4096,8192}_sha256_test`

## Refreshing

    vectors/wycheproof/fetch.sh           # download at COMMIT, gzip, rewrite MANIFEST.json
    vectors/wycheproof/fetch.sh --check   # verify the vendored files against MANIFEST.json (make vectors)

To move to a newer upstream commit, change `COMMIT` in `fetch.sh`, run it, run the three runners, and
review every changed count and allow-list entry in the same PR. Every runner also checks the manifest
hash of each file before it uses it and fails on a mismatch, and fails if the set of files it covers
differs from `MANIFEST.json`.

## Runners

| SDK | File | Run |
|-----|------|-----|
| TS | `packages/ts/test/wycheproof.test.ts` | `cd packages/ts && node --test test/wycheproof.test.ts` |
| Python | `packages/py/tests/test_wycheproof.py` | `PYTHONPATH=packages/py python3 -m unittest discover -s packages/py -t packages/py -p test_wycheproof.py` |
| Go | `packages/go/wycheproof_test.go` | `cd packages/go && go test -run Wycheproof -v .` |

All three run with each SDK's unit tests (`make unit`). Each takes a second or two.

What each group goes through:

| Vectors | TS | Python | Go |
|---|---|---|---|
| ML-KEM-1024 keygen, decaps, encaps | `cnsaKemFromSecret`, `cnsaKemDecaps`, `cnsaKemEncaps` | `cnsa_kem_secret`, `cnsa_decaps`, `cnsa_encaps` | `KeyFromSecretSuite(seal, PQL-CNSA)`, `ParseCNSAKEMPublic().Encaps` |
| ML-KEM-768 decaps | `xwingDecaps` with the vector's ML-KEM key | `xwing_decaps` with the vector's ML-KEM key | `crypto/mlkem` calls as `XWingFromSeed`/`Decaps` make them |
| ML-KEM-768 encaps | `xwingEncaps(ek \|\| pk_X)` | `xwing_encaps(ek + pk_X)` | `ParseXWingPublic(ek \|\| pk_X).Encaps` |
| ML-DSA-44 | webhooks Verifier key import + verify call | same | same |
| ML-DSA-65 | `mldsa65Public` + tokens call (empty ctx) / composite call (ctx) | `mldsa65_verify` / composite call | `ParseTokenPublic` + `mldsa.Verify` |
| ML-DSA-87 | `mldsa87Public` + `mldsa87Verify` | `mldsa87_verify` | `ParseMLDSA87Public().Verify` |
| X25519 | `xwingDecaps` with sk_X = vector private, ct_X = vector public | `xwing_decaps`, same | `crypto/ecdh` calls as `XWingPrivate.Decaps` makes them |
| Ed25519 | composite's key import + verify call | same | `ParseCompositePublic` + `ed25519.Verify` |
| AES-256-GCM | seal/open cipher calls (decrypt, then re-encrypt) | `AESGCM` as seal/open | `cipher.NewGCM` Open/Seal as core |
| ECDH P-384 | `highKemFromSecret` + `highKemDecaps`, ct_E = vector point | `HighKemSecret` + `high_decaps` | `KeyFromSecretSuite(seal, PQL-HIGH)` + `Decaps` |
| ECDSA P-384 SHA-512 | `p384Public` + composite87 ECDSA call | `p384_public` + `_p384_verify_p1363` (PQL's r/s range check) | `ParseComposite87Public` + composite87 `ecdsa.Verify` call |
| ECDSA P-256 (ES256) | `legacy.loadJwks` + legacy verify call | `legacy.load_jwks` + `legacy._sig_ok` | `legacy.LoadJWKS` + legacy verify call |
| RSA PKCS#1 v1.5 (RS256) | `legacy.loadJwks` + legacy verify call | `legacy.load_jwks` + `legacy._sig_ok` | `legacy.LoadJWKS` + legacy verify call |
| HKDF-SHA256 / 384 | `hkdfSha256` / seal key schedule `hkdfSync('sha384')` | `hkdf_sha256` / `hkdf_sha384` | `hkdf.Key` as `SealKeys` / `SealKeysFor` |

When a primitive is only used inside a composition (X-Wing, the PQL-HIGH KEM), the runner feeds the
vector through the composed decaps with a fixed other half and checks the result through the
combiner, so the vector's attacker-controlled input enters exactly where it does in `open`.

## Policy

- Every `valid` case must pass (and produce the vector's output), every `invalid` case must be
  rejected. Anything else is a real failure and fails the test.
- `acceptable` cases are compared with an explicit, commented per-SDK allow-list in each runner (the
  first listed flag present on a case decides). Current stances: X25519 all-zero output (and the
  low-order points that cause it) rejected by all three engines, which spec/suites.md §2 allows;
  other X25519 classes computed per RFC 7748. P-384 compressed points rejected (PQL takes only
  uncompressed SEC1). RSA DigestInfo without NULL rejected. Ed25519 mixed-order keys accepted
  everywhere. Small-order Ed25519 public keys are rejected everywhere: PQL refuses them itself at
  import with a constant table, because the engines disagreed (node:crypto rejected them, pyca and
  Go accepted them).
- Cases an engine API or PQL's encoding cannot express are skipped by flag or group type and the
  count is printed, never silently: ML-KEM expanded decapsulation keys (PQL stores seeds), the fixed
  `m` of derandomized encaps (the ek import is still checked), AES-GCM other than AES-256 / 96-bit
  nonce / 128-bit tag, and ECDH SPKI-level cases (ASN.1 encoding, explicit or other curves: PQL
  carries raw SEC1 points with the curve fixed by the suite).
- Each runner prints, per file: passed, rejected-as-expected, acceptable (by flag and outcome),
  skipped (by reason).
