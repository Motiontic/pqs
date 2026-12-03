# PQS suites v0

Normative. A suite fixes every algorithm for a key and for the bytes it produces. Suite ids are the
2-byte field in `PQS1` envelopes and `PQSG` signatures ([envelope.md](envelope.md)).

| Id | Name | Status in v0 |
|---|---|---|
| `0x0000` | — | invalid, never assigned |
| `0x0001` | PQS-DEFAULT | seal, sign, token |
| `0x0002` | PQS-HIGH | reserved for L11 (P-384 + ML-KEM-1024, P-384 + ML-DSA-87); rejected in v0 |
| `0x0003` | PQS-CNSA | reserved for L11; rejected in v0 |
| `0x00FF` | PQS-LEGACY | classical keys imported for read-only use; never seals, signs, opens or verifies a `PQS1`/`PQSG` |
| other | — | unassigned; rejected |

An SDK rejects any suite id it does not implement. There is no negotiation and no downgrade: the
suite is read from the bytes and must be one the caller's keyset holds a key for.

## 1. Engines

PQS never implements primitive math. Every primitive below is called from: Node `node:crypto`
(OpenSSL >= 3.5), Python `cryptography` >= 47 (OpenSSL >= 3.5), or the Go standard library
(Go >= 1.27: `crypto/mlkem`, `crypto/mldsa`, `crypto/ecdh`, `crypto/ed25519`, `crypto/sha3`,
`crypto/hkdf`). Only the compositions in this file are written by PQS, and they must match it byte
for byte.

## 2. PQS-DEFAULT: seal (X-Wing KEM + AES-256-GCM)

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

## 3. PQS-DEFAULT: sign (composite ML-DSA-65 + Ed25519)

Composite signature `id-MLDSA65-Ed25519-SHA512` following RFC 10073 (composite ML-DSA). Secret key:
64 bytes = ML-DSA-65 seed (32, FIPS 204 `ξ`) `||` Ed25519 private key (32, RFC 8032 seed). Public key:
1984 bytes = ML-DSA-65 public key (1952) `||` Ed25519 public key (32). Signature: 3373 bytes =
ML-DSA-65 signature (3309) `||` Ed25519 signature (64).

    Prefix = ASCII "CompositeAlgorithmSignatures2025"     # 32 bytes
    Label  = ASCII "COMPSIG-MLDSA65-Ed25519-SHA512"       # 30 bytes

    Sign(sk, M, ctx):                                     # PQS always passes ctx = sig_header (15 bytes)
      M'      = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M)
      sig_D   = ML-DSA-65.Sign(sk_D, M', context = Label) # FIPS 204 pure ML-DSA, hedged
      sig_E   = Ed25519.Sign(sk_E, M')                    # RFC 8032 pure Ed25519
      return sig_D || sig_E

    Verify(pk, M, ctx, sig):
      valid iff ML-DSA-65.Verify(pk_D, M', sig_D, context = Label) AND Ed25519.Verify(pk_E, M', sig_E)

Both components are always evaluated; there is no "either one is enough" mode. ML-DSA signing is
hedged (engine randomness), so signatures are not reproducible; tests compare `M'` and check that
fresh signatures verify.

## 4. PQS-DEFAULT: token (ML-DSA-65 JWS)

JOSE `alg` `ML-DSA-65` per RFC 9964: pure ML-DSA-65 over the JWS signing input with an empty
context. Secret key: 32-byte ML-DSA-65 seed. Public key: 1952 bytes. See [tokens.md](tokens.md).

## 5. PQS-LEGACY (`0x00FF`)

Marks classical keys imported so old data and old tokens can still be **read** during migration:
RS256 / ES256 JWT verification (`legacy.verifyJwt`, L05) and similar read-only helpers. A PQS-LEGACY
key can never seal, sign, or issue, and `open`/`verify` reject `PQS1`/`PQSG` bytes carrying suite
`0x00FF` (vectors `wrong-suite-legacy`).
