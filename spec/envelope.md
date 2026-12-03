# PQS envelope v0 (`PQS1`)

Normative. Every SDK (TS, Python, Go) must produce and accept exactly these bytes. Any change here is
a wire-format change: it needs a human reviewer and new vectors. Algorithms are defined in
[suites.md](suites.md), key ids in [keyset.md](keyset.md). Integers are big-endian. `||` is concatenation.

## 1. Sealed envelope

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | ASCII `PQS1` (`50 51 53 31`) |
| 4 | 1 | version | `0x00` (v0) |
| 5 | 2 | suite id | `0x0001` PQS-DEFAULT, `0x0002` PQS-HIGH, `0x0003` PQS-CNSA |
| 7 | 8 | key id | `kid` of the recipient seal key ([keyset.md](keyset.md)) |
| 15 | 1120 | kem ciphertext | X-Wing ciphertext: ML-KEM-768 ciphertext (1088) `||` X25519 ephemeral public key (32) |
| 1135 | 12 | nonce | AES-256-GCM nonce |
| 1147 | n + 16 | aead | AES-256-GCM ciphertext of the n-byte plaintext `||` 16-byte tag |
| 1163 + n | 32 | commitment | key commitment (§2) |

The table shows PQS-DEFAULT. For the other suites only the KEM ciphertext length `c` changes
(suites.md §8): PQS-HIGH `c = 1665` (ML-KEM-1024 ciphertext `||` P-384 ephemeral point), PQS-CNSA
`c = 1568`. In general `header` = bytes `[0, 27 + c)` (magic through nonce) and total length =
`27 + c + n + 48`; for PQS-DEFAULT that is 1147 and `1195 + n` (minimum 1195, empty plaintext),
for PQS-HIGH 1692 and `1740 + n`, for PQS-CNSA 1595 and `1643 + n`. The suite id is read before
any length that depends on it.

## 2. Seal

Input: recipient seal key (X-Wing public key `pk`, `kid`), plaintext `P`.

    (ct_kem, ss) = X-Wing.Encaps(pk)                    # suites.md §2
    nonce        = 12 random bytes
    header       = "PQS1" || 0x00 || u16(0x0001) || kid || ct_kem || nonce
    th           = SHA-256(header)
    dek          = HKDF-SHA256(ikm = ss, salt = "PQS1 v0 seal", info = "PQS1 dek"    || th, L = 32)
    commitment   = HKDF-SHA256(ikm = ss, salt = "PQS1 v0 seal", info = "PQS1 commit" || th, L = 32)

PQS-HIGH and PQS-CNSA use their own KEM (suites.md §6.2, §7.1), put their suite id in the header,
and replace SHA-256 with SHA-384 in `th` and in both HKDFs (`L` stays 32). Everything else is
identical.
    aead         = AES-256-GCM.Encrypt(key = dek, nonce = nonce, aad = header, P)   # ciphertext || tag
    envelope     = header || aead || commitment

HKDF is RFC 5869 extract-then-expand. Strings are ASCII without a terminator. The **data encryption key
(DEK)** of an envelope is `dek`; it is a function of the X-Wing shared secret and the whole header, so
the header (suite, key id, KEM ciphertext, nonce) is bound twice: as AEAD associated data and through
the key schedule. `commitment` makes the envelope key-committing: it can only be produced by a party
holding `ss`, and a ciphertext cannot be crafted to open under two different keys.

## 3. Open

Open must fail closed. On any failure it returns **one** error type (`PQSOpenError` / `OpenError`) and
**no** plaintext, not even a prefix. Steps, in order:

1. `len < 7` → error. (Truncated.)
2. magic ≠ `PQS1` → error. version ≠ `0x00` → error.
3. suite not one of `0x0001`, `0x0002`, `0x0003` → error. `0x00FF` (PQS-LEGACY) is **never**
   accepted by `open`; unknown ids are errors. `len <` the suite's minimum (1195 / 1740 / 1643) →
   error.
4. Look up `kid` among the keyset's keys whose purpose is `seal` (any status, see
   keyset.md). Not found, or the key's suite differs from the envelope's suite → error.
5. `ss = KEM.Decaps(sk, ct_kem)` for the suite; recompute `dek`, `commitment` from `header`.
6. Compare commitment in constant time. Mismatch → error. (Checked before decryption.)
7. AES-256-GCM decrypt with `aad = header`. Tag failure → error. Return `P` only after the tag verifies.

Error messages must not say which step failed (no oracle). SDKs may log a reason at debug level.

## 4. Text form

`"pqs1." || base64url(envelope)` — RFC 4648 §5 alphabet, **no padding**, no whitespace, lowercase
`pqs1.` prefix. Parsers reject: another prefix (case-sensitive), `=` padding, characters outside the
alphabet, and non-canonical encodings (the trailing bits of the last character must be zero).

## 5. Detached signature (`PQSG`)

Produced by `sign`, checked by `verify`. Algorithms in [suites.md](suites.md) §3.

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | ASCII `PQSG` (`50 51 53 47`) |
| 4 | 1 | version | `0x00` |
| 5 | 2 | suite id | `0x0001` (or `0x0002`, `0x0003`) |
| 7 | 8 | key id | `kid` of the signing key |
| 15 | 3309 | ML-DSA-65 signature | |
| 3324 | 64 | Ed25519 signature | |

`sig_header` = bytes `[0, 15)`. Total length is exactly 3388 for PQS-DEFAULT. PQS-HIGH: bytes
`[15, 4642)` ML-DSA-87 signature, `[4642, 4738)` ECDSA-P384 `r || s`, total exactly 4738. PQS-CNSA:
bytes `[15, 4642)` ML-DSA-87 signature, total exactly 4642 (suites.md §6.3, §7.2). The composite signature is computed over
the message with `ctx = sig_header` (suites.md §3), so suite and key id are signed.

Verify fails closed with one error type (`PQSVerifyError`) when: the length is not the suite's exact
length, magic/version are wrong, the suite is not `0x0001`/`0x0002`/`0x0003`, the kid is not a
`sign` key of that same suite in the keyset, **or either** component signature fails. Both halves are always checked; a signature with either half stripped is the wrong
length and fails.

Text form: `"pqsg." || base64url(signature)`, same rules as §4.

## 6. Test-only hook

To make vectors deterministic, each SDK exposes a hook that is **only reachable from tests** (not
exported from the public package entry point, or guarded by a build tag / env flag documented in the
SDK). It overrides the two random inputs of seal:

- `encapsulation`: a fixed `(ct_kem, ss)` pair in place of `X-Wing.Encaps(pk)`. This fixes the DEK,
  which is derived from `ss` (§2). No engine exposes derandomized ML-KEM encapsulation, so vectors
  record a real encapsulation and inject it.
- `nonce`: a fixed 12-byte nonce.

With the hook set, `seal` must reproduce the vector's envelope byte for byte. Production code paths
must never read the hook.

## 7. Vectors

`spec/vectors/` (see [vectors/README.md](vectors/README.md)): `seal.json`, `seal-negative.json`,
`sign.json`, `sign-negative.json`, `tokens.json`, keys in `keys.json` (PQS-DEFAULT, unchanged since
v0), and `suites.json` (PQS-HIGH and PQS-CNSA keys, positives and negatives).
