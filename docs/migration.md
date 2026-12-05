# Migration guide

Two migrations: getting an existing app off classical public-key crypto (RSA, ECDH, RS256/ES256
JWTs) onto PQL, and later moving between PQL suites. Both follow the same rule: **old data stays
readable, new data is post-quantum, and nothing is switched off before it is unused.** The worked
example is `usecases/uc8-migration` (a seeded legacy Node app, scanned and swapped while old tokens
and records keep working).

## Part 1: classical to PQL

### 1. Inventory: `pql scan` and `pql cbom`

    pql scan --format json -o scan.json .        # Node/Python/Go source, manifests, JWT/JWKS, TLS/SSH configs, PEM certs
    pql cbom --from scan.json -o cbom.json       # CycloneDX 1.7 CBOM, validates against the official schema
    pql scan --fail-on-vulnerable .              # exit 3 while anything quantum-vulnerable remains (CI gate)

Every finding says the algorithm, its use and whether it is quantum-vulnerable. Scan output never
contains key material. Triage by **what an attacker records today and decrypts later**:

| Finding | Harvest-now-decrypt-later risk | Move to |
|---|---|---|
| RSA-OAEP / ECDH / ECIES protecting stored or transmitted data | high: recorded ciphertext breaks once a CRQC exists | `seal` |
| TLS key exchange (X25519, P-256 ECDHE) | high for long-lived secrets in transit | hybrid TLS (Node `tls` from `pqlock`, Go `tls` package; X25519MLKEM768) |
| RS256 / ES256 login tokens, short-lived | low today (forgery needs a CRQC at signing time) | `tokens` (ML-DSA-65) |
| Code / release / webhook signatures | medium: long-lived trust anchors | `sign`, `webhooks` |
| SSH host keys, X.509 certs | depends on your PKI | outside PQL v0.1 (track in the CBOM) |

### 2. Policy

Commit `pql.policy.yaml` at the app root and read it at startup with `policy.load()`:

    suite: PQL-DEFAULT
    fips: false
    legacy: verify-only      # old classical tokens readable during migration, never created (default: deny)
    rotate_every: 90d
    cbom: ./cbom.json

In 0.2 PQL enforces two fields:
- `fips: true` turns on FIPS mode (see the threat model) and fails startup if the engine is not in
  FIPS mode.
- `legacy` decides whether the `legacy` module may verify old RS256/ES256 tokens. The default is
  `deny`: `legacy.verifyJwt` refuses with the policy error unless you pass it a policy that says
  `legacy: verify-only`. Turn it on only for the migration window.

`suite`, `rotate_every` and `cbom` record your decisions for your own code and reviews; PQL does
not act on them yet. `tokens.check` never accepts a classical `alg`, whatever the policy says.

### 3. Keys

Create one keyset per purpose (`seal`, `sign`, `token`). Private keysets go to your secret
manager; services that only encrypt or verify load the public keyset. Never commit a private
keyset (`.gitignore` already excludes `*.key`, `*.pem`, `.env`).

### 4. Dual-read, PQ-write

**Data.** New writes: `seal(keyset, plaintext)`. Reads: try the PQL envelope first (`pql1.` text or
`PQL1` magic), fall back to your old RSA/ECDH decryption for records that predate the switch. Then
re-encrypt old records in the background (open with the legacy code, `seal` with PQL) and remove
the legacy path when the backfill reaches zero.

**Tokens.** Issue only ML-DSA-65 tokens. During the token lifetime, check new tokens with
`tokens.check` and old ones with `legacy.verifyJwt(token, legacy.loadJwks(jwks), {iss, aud, policy})`,
where `policy` is the loaded `pql.policy.yaml` with `legacy: verify-only` (Python: the `policy=`
keyword; Go: `legacy.Options.Policy`). It accepts **only** RS256 (>= 2048-bit) and ES256,
refuses `none`/HS256 confusion, and never issues. `tokens.check` never accepts a classical `alg`, so the two paths cannot be confused.
After the longest old token expires, set `legacy: deny` (or remove the line: deny is the default),
which turns the legacy verifier off, and then delete the legacy code path.

**Transport.** Put hybrid TLS in front (Node: `tls.serverOptions()` / `clientConfig()` from
`pqlock`; Go: the `tls` package; Python has no TLS helper yet, so set the groups in your server or
proxy; groups
X25519MLKEM768 first) and watch `negotiatedGroup()` to see how many clients still fall back.

### 5. Verify you are done

`pql scan --fail-on-vulnerable` exits 0 (or only lists findings you have accepted in the CBOM), the
CBOM shows no quantum-vulnerable algorithms in use, and no code imports the `legacy` module.

## Part 2: rotating keys and changing suites

A keyset can hold keys of several suites. The bytes carry the suite and the key id, and `open` /
`verify` use the key with that id only if it has the same suite, so a rewritten suite id is
rejected rather than reinterpreted.

    ks = add(ks, suite: PQL-HIGH)     # new key, status active
    ks = promote(ks, newKid)          # new data uses it; the old key stays to open old data
    ... re-encrypt / re-sign what matters ...
    ks = retire(ks, oldKid)           # still opens and verifies, never seals or signs
    remove the old key from the file  # the only way to stop it opening

Equivalent calls: TS `keyset.add(ks, { suite: 'PQL-HIGH' })`, Python `keyset.add(ks,
suite="PQL-HIGH")`, Go `keyset.Add(ks, keyset.WithSuite(keyset.SuiteHigh))`.

`add` without a suite creates a key of the primary key's suite in every SDK (since 0.2; 0.1 added
a PQL-DEFAULT key), so rotating a PQL-HIGH or PQL-CNSA keyset keeps it at that level. Pass a suite
only to move a keyset to another suite on purpose.

Limits in v0.1:

- **Data-key records** (`rotate`, `seal_batch`, `stream`) have a fixed size for a PQL-DEFAULT
  envelope. With a PQL-HIGH or PQL-CNSA primary, creating or re-wrapping a record is refused with a
  keyset error. Existing records under PQL-DEFAULT keys keep opening from a mixed keyset. Keep the
  `seal` keyset that backs batches/streams on PQL-DEFAULT until a later record format.
- **Token keysets** are PQL-DEFAULT only (ML-DSA-65 JWS).
- `pql keys new` and `pql keys add` on the command line create PQL-DEFAULT keys only, whatever the
  suite of the keys already in the keyset. `pql keys add` + `pql keys promote` on a PQL-HIGH or
  PQL-CNSA keyset therefore downgrades the primary to PQL-DEFAULT. Rotate HIGH/CNSA keysets with an
  SDK (`add` with the suite named).
