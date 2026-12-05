# PQL suites v0 (v0.1: PQL-HIGH and PQL-CNSA added)

Normative. A suite fixes every algorithm for a key and for the bytes it produces. Suite ids are the
2-byte field in `PQL1` envelopes and `PQLG` signatures ([envelope.md](envelope.md)).

| Id | Name | Status in v0 |
|---|---|---|
| `0x0000` | — | invalid, never assigned |
| `0x0001` | PQL-DEFAULT | seal, sign, token |
| `0x0002` | PQL-HIGH | seal, sign (P-384 + ML-KEM-1024, P-384 + ML-DSA-87), §6 |
| `0x0003` | PQL-CNSA | seal, sign (ML-KEM-1024, ML-DSA-87, SHA-384), §7 |
| `0x00FF` | PQL-LEGACY | classical keys imported for read-only use; never seals, signs, opens or verifies a `PQL1`/`PQLG` |
| other | — | unassigned; rejected |

An SDK rejects any suite id it does not implement. There is no negotiation and no downgrade: the
suite is read from the bytes and must be one the caller's keyset holds a key for. The key found by
`kid` must also carry that same suite; a `kid` of a key from another suite is an error, so suite
bytes cannot be rewritten to re-interpret an envelope under a different composition.

Token keysets (`token` purpose) exist only for PQL-DEFAULT in v0.1. `create`/`load` of a `token`
key with suite PQL-HIGH or PQL-CNSA is an error (JOSE ML-DSA-87 tokens are a later version).

## 1. Engines

PQL never implements primitive math. Every primitive below is called from: Node `node:crypto`
(OpenSSL >= 3.5), Python `cryptography` >= 47 (OpenSSL >= 3.5), or the Go standard library
(Go >= 1.27: `crypto/mlkem`, `crypto/mldsa`, `crypto/ecdh`, `crypto/ed25519`, `crypto/sha3`,
`crypto/hkdf`). Only the compositions in this file are written by PQL, and they must match it byte
for byte.

## 2. PQL-DEFAULT: seal (X-Wing KEM + AES-256-GCM)

**X-Wing** (ML-KEM-768 + X25519 hybrid KEM, per the X-Wing specification by Connolly, Schwabe,
Westerbaan). Secret key: a 32-byte seed. Public key: 1216 bytes. Ciphertext: 1120 bytes. Shared
secret: 32 bytes.

    XWingLabel = 5c 2e 2f 2f 5e 5c                      # ASCII "\./" || "/^\"

    KeyGen(seed):                                        # seed: 32 bytes
      expanded = SHAKE256(seed, 96 bytes)
      (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(d = expanded[0:32], z = expanded[32:64])
                     # = ML-KEM-768 key from the 64-byte seed d || z (FIPS 203)
      sk_X = expanded[64:96]
      pk_X = X25519(sk_X, 9)
      pk   = pk_M || pk_X                                # 1184 + 32

    Encaps(pk):
      (ct_M, ss_M) = ML-KEM-768.Encaps(pk_M)
      ek_X = 32 random bytes;  ct_X = X25519(ek_X, 9);  ss_X = X25519(ek_X, pk_X)
      ss   = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
      ct   = ct_M || ct_X                                # 1088 + 32

    Decaps(seed, ct):
      re-derive sk_M, sk_X, pk_X from seed (KeyGen)
      ss_M = ML-KEM-768.Decaps(sk_M, ct_M)               # implicit rejection, never errors on bad ct
      ss_X = X25519(sk_X, ct_X)
      ss   = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)

The secret seed is the only stored secret; engines that take a 64-byte ML-KEM seed (`d || z`) are fed
`expanded[0:64]`. An engine that rejects an all-zero X25519 output makes `open` fail, which is fine.

**DEM**: HKDF-SHA256 key schedule and AES-256-GCM (12-byte nonce, 16-byte tag), and the 32-byte key
commitment, exactly as in [envelope.md](envelope.md) §2.

## 3. PQL-DEFAULT: sign (composite ML-DSA-65 + Ed25519)

Composite signature `id-MLDSA65-Ed25519-SHA512` following RFC 10073 (composite ML-DSA). Secret key:
64 bytes = ML-DSA-65 seed (32, FIPS 204 `ξ`) `||` Ed25519 private key (32, RFC 8032 seed). Public key:
1984 bytes = ML-DSA-65 public key (1952) `||` Ed25519 public key (32). Signature: 3373 bytes =
ML-DSA-65 signature (3309) `||` Ed25519 signature (64).

    Prefix = ASCII "CompositeAlgorithmSignatures2025"     # 32 bytes
    Label  = ASCII "COMPSIG-MLDSA65-Ed25519-SHA512"       # 30 bytes

    Sign(sk, M, ctx):                                     # PQL always passes ctx = sig_header (15 bytes)
      M'      = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M)
      sig_D   = ML-DSA-65.Sign(sk_D, M', context = Label) # FIPS 204 pure ML-DSA, hedged
      sig_E   = Ed25519.Sign(sk_E, M')                    # RFC 8032 pure Ed25519
      return sig_D || sig_E

    Verify(pk, M, ctx, sig):
      valid iff ML-DSA-65.Verify(pk_D, M', sig_D, context = Label) AND Ed25519.Verify(pk_E, M', sig_E)

Both components are always evaluated; there is no "either one is enough" mode. ML-DSA signing is
hedged (engine randomness), so signatures are not reproducible; tests compare `M'` and check that
fresh signatures verify.

## 4. PQL-DEFAULT: token (ML-DSA-65 JWS)

JOSE `alg` `ML-DSA-65` per RFC 9964: pure ML-DSA-65 over the JWS signing input with an empty
context. Secret key: 32-byte ML-DSA-65 seed. Public key: 1952 bytes. See [tokens.md](tokens.md).

## 5. PQL-LEGACY (`0x00FF`)

Marks classical keys imported so old data and old tokens can still be **read** during migration:
RS256 / ES256 JWT verification (`legacy.verifyJwt`, L05) and similar read-only helpers. A PQL-LEGACY
key can never seal, sign, or issue, and `open`/`verify` reject `PQL1`/`PQLG` bytes carrying suite
`0x00FF` (vectors `wrong-suite-legacy`).

Legacy verification is off by default. `legacy.verifyJwt` takes the application's policy and,
before it reads the token, fails with the policy error (never the verify error) unless the policy
says `legacy: verify-only`. A missing policy is the default policy, whose `legacy` is `deny`, in
every SDK.

## 6. PQL-HIGH (`0x0002`)

Higher security level, still hybrid: every classical half is NIST P-384, every PQ half is the
category-5 parameter set. Engines: Node `node:crypto` (`ml-kem-1024`, `ml-dsa-87`, `ec` P-384),
pyca `cryptography` (`MLKEM1024*`, `MLDSA87*`, `SECP384R1`), Go (`crypto/mlkem` 1024,
`crypto/mldsa` `MLDSA87`, `crypto/ecdh.P384`, `crypto/ecdsa` P-384). All three expose every
primitive; nothing is hand-rolled.

### 6.1 P-384 encodings (both PQL-HIGH halves)

- Private scalar: 48 bytes, big-endian, and `1 <= d < n` where
  `n = ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973`.
  SDKs check the range on the bytes before handing the scalar to the engine (some engines silently
  reduce out-of-range scalars, others reject them; PQL must not depend on which).
- Public point: SEC1 **uncompressed**, 97 bytes, first byte `0x04`. Compressed (`0x02`/`0x03`) and
  hybrid (`0x06`/`0x07`) forms are rejected even where an engine would accept them; the point must
  be on the curve (the engine checks this on import).

### 6.2 Seal: MLKEM1024-P384 hybrid KEM + AES-256-GCM

Secret key: 112 bytes = ML-KEM-1024 seed `d || z` (64, FIPS 203) `||` P-384 private scalar (48).
Public key: 1665 bytes = ML-KEM-1024 encapsulation key (1568) `||` P-384 public point (97).
KEM ciphertext: 1665 bytes. Shared secret: 32 bytes.

    HighKemLabel = ASCII "PQL-HIGH MLKEM1024-P384"           # 23 bytes

    Encaps(pk):
      (ct_M, ss_M) = ML-KEM-1024.Encaps(pk_M)
      e            = fresh P-384 key pair from the engine
      ct_E         = SEC1-uncompressed(e.public)              # 97 bytes
      ss_E         = ECDH-P384(e.private, pk_E)               # x-coordinate, 48 bytes
      ss           = SHA3-256(ss_M || ss_E || ct_E || pk_E || HighKemLabel)
      ct           = ct_M || ct_E                             # 1568 + 97

    Decaps(sk, ct):
      ss_M = ML-KEM-1024.Decaps(sk_M, ct_M)                   # implicit rejection
      ss_E = ECDH-P384(sk_E, ct_E)                            # ct_E must pass §6.1, else open fails
      ss   = SHA3-256(ss_M || ss_E || ct_E || pk_E || HighKemLabel)

The combiner has the X-Wing / composite-KEM shape (both shared secrets, the classical ciphertext
and public key, a fixed label). The secret key stores both component keys instead of one seed so
no engine has to derive a P-384 scalar from hash output.

**DEM**: the envelope.md §2 schedule with SHA-384 in place of SHA-256 (`th = SHA-384(header)`,
HKDF-SHA384, same salt and info strings, `L = 32`), AES-256-GCM, 32-byte commitment.

### 6.3 Sign: composite ML-DSA-87 + ECDSA-P384-SHA512

Following RFC 10073's `id-MLDSA87-ECDSA-P384-SHA512`, with one deliberate difference: the ECDSA
half is the fixed-width IEEE P1363 form `r || s` (96 bytes) instead of DER, so `PQLG` keeps a fixed
length per suite.

Secret key: 80 bytes = ML-DSA-87 seed (32, FIPS 204 `ξ`) `||` P-384 private scalar (48).
Public key: 2689 bytes = ML-DSA-87 public key (2592) `||` P-384 public point (97).
Signature: 4723 bytes = ML-DSA-87 signature (4627) `||` ECDSA `r || s` (96).

    Prefix = ASCII "CompositeAlgorithmSignatures2025"         # 32 bytes, as §3
    Label  = ASCII "COMPSIG-MLDSA87-ECDSA-P384-SHA512"        # 33 bytes

    Sign(sk, M, ctx):                                         # ctx = sig_header (15 bytes)
      M'    = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M)
      sig_D = ML-DSA-87.Sign(sk_D, M', context = Label)       # hedged
      sig_E = ECDSA-P384.Sign(sk_E, M', hash = SHA-512)       # r || s, each 48 bytes big-endian
      return sig_D || sig_E

    Verify(pk, M, ctx, sig):
      valid iff ML-DSA-87.Verify(pk_D, M', sig_D, context = Label)
            AND ECDSA-P384.Verify(pk_E, M', r || s, hash = SHA-512)

Both halves are always evaluated. ECDSA signatures are randomized and malleable (`s` and `n - s`
both verify); PQL never uses a signature as an identifier, so this is not a problem.

## 7. PQL-CNSA (`0x0003`)

For deployments that must follow NSA CNSA 2.0: PQ-only at the category-5 level, AES-256 and
SHA-384. No classical half. Engines as §6.

### 7.1 Seal: ML-KEM-1024 + AES-256-GCM

Secret key: 64 bytes = ML-KEM-1024 seed `d || z`. Public key: 1568 bytes. KEM ciphertext: 1568
bytes. `ss` is the ML-KEM-1024 shared secret (32 bytes) unchanged. DEM: as §6.2 (HKDF-SHA384,
SHA-384 header hash, AES-256-GCM, 32-byte commitment).

### 7.2 Sign: ML-DSA-87

Secret key: 32-byte ML-DSA-87 seed. Public key: 2592 bytes. Signature: 4627 bytes.

    Sign(sk, M, ctx):   sig = ML-DSA-87.Sign(sk, M, context = ctx)   # pure ML-DSA, ctx = sig_header, hedged
    Verify(pk, M, ctx, sig): ML-DSA-87.Verify(pk, M, sig, context = ctx)

## 8. Sizes

| Suite | seal secret | seal public | KEM ct | envelope header | min envelope | sign secret | sign public | `PQLG` length |
|---|---|---|---|---|---|---|---|---|
| PQL-DEFAULT | 32 | 1216 | 1120 | 1147 | 1195 | 64 | 1984 | 3388 |
| PQL-HIGH | 112 | 1665 | 1665 | 1692 | 1740 | 80 | 2689 | 4738 |
| PQL-CNSA | 64 | 1568 | 1568 | 1595 | 1643 | 32 | 2592 | 4642 |
