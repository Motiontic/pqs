# PQL keyset v0

Normative. A keyset is the unit an application loads: one **purpose**, one or more keys, exactly one
primary. Algorithms per suite are in [suites.md](suites.md).

## 1. Purposes and domain separation

| Purpose | Code | Used by | Key material (PQL-DEFAULT) |
|---|---|---|---|
| `seal` | `0x01` | `seal`, `open` | X-Wing seed (32) → public key 1216 |
| `sign` | `0x02` | `sign`, `verify` | ML-DSA-65 seed (32) `||` Ed25519 key (32) → public key 1984 |
| `token` | `0x03` | `tokens.issue`, `tokens.check` | ML-DSA-65 seed (32) → public key 1952 |

PQL-HIGH and PQL-CNSA key material is in suites.md §6–§8 (`seal` and `sign` only; no `token`).

A keyset has exactly one purpose and every key in it has that purpose. Every operation checks the
purpose before touching key material: a `token` or `sign` keyset passed to `seal`/`open` is an error,
and so on for every pair (vector `wrong-purpose`). The purpose code is also mixed into the key id, so
the same public bytes under two purposes never share a kid.

## 2. Key id

    kid = SHA-256("PQL1 kid" || u16(suite id) || u8(purpose code) || public key)[0:8]

8 bytes. In JSON and in JWS headers it is written as lowercase hex (keyset files) or base64url
(JWS `kid`). Kids are identifiers, not secrets; collisions within a keyset are rejected on add.

## 3. Key status

| Status | seal / sign / issue | open / verify / check |
|---|---|---|
| `primary` | yes (exactly one per keyset) | yes |
| `active` | no | yes |
| `retired` | no | yes (old data stays readable) |

Operations: `create(purpose, suite)` → new keyset with one primary key; `add` → new key, status
`active`; `promote(kid)` → that key becomes `primary`, the old primary becomes `active`;
`retire(kid)` → `retired` (the primary cannot be retired; promote another first). Removing a key
from the file is the only way to stop it opening/verifying; there is no `destroyed` status in v0.

## 4. File format (JSON)

    {
      "pql_keyset": 0,
      "purpose": "seal",
      "keys": [
        {
          "kid": "3f9c0d1e2a4b5c6d",
          "suite": "PQL-DEFAULT",
          "status": "primary",
          "created": "2026-12-03T16:00:00Z",
          "public": "<base64url public key>",
          "secret": "<base64url secret seed>"
        }
      ]
    }

- `pql_keyset` is the format version; loaders reject other values.
- `suite` is per key: `PQL-DEFAULT`, `PQL-HIGH` or `PQL-CNSA`. One keyset may mix suites (that is
  how an application migrates: `add` a PQL-HIGH key, `promote` it, keep the old key to open old
  data). `seal`/`sign` use the primary key's suite; `open`/`verify` use the suite in the bytes and
  require the key with that `kid` to carry it. `create` takes the suite as an option (default
  PQL-DEFAULT); `add` without a suite uses the primary key's suite. The kid includes the suite id
  (§2).
- `secret` is present in a **private** keyset and absent in a **public** keyset (what a verifier or
  encryptor-only service loads). A public seal keyset can seal but not open. A keyset where some
  keys have `secret` and some do not is rejected.
- Serializing writes the public form unless the caller explicitly asks for the secrets.
- Loaders recompute `public` from `secret` and `kid` from `public`, and reject the file on mismatch,
  duplicate kids, zero or several primaries, or a key whose suite is unknown. PQL-LEGACY keys never
  appear in `seal`/`sign`/`token` keysets.
- Base64url here is unpadded, as in envelope.md §4.

### 4.1 Strict parsing

Every SDK parses a keyset file by the same rules, so a file either loads everywhere or nowhere. The
cross-SDK differential fuzzer (`conformance/diff.mjs`) checks this on every PR.

- The file is valid UTF-8 without a byte-order mark.
- Member names are matched exactly and case-sensitively. A member not listed in this section is
  rejected, at the top level and inside each key object.
- A member name appears at most once in each object, at any depth. A repeated name (after
  decoding escapes) is rejected, never resolved to one of its values.
- `null` is never a valid member value; an optional member is absent, not `null`.
- `pql_keyset` is the JSON integer `0`, written exactly `0` (not `0.0`, `0e0` or `-0`).
- `created` matches `YYYY-MM-DDTHH:MM:SS[.F]Z`, where `F` is 1 to 9 digits, and `T` and `Z` are
  uppercase. It must be a real UTC calendar time: year 0001–9999, month 01–12, a day that exists
  in that month (Gregorian leap years), hour 00–23, minute 00–59, second 00–59.

A private keyset is a secret. PQL never writes one to a repository: `.gitignore` excludes `*.key`,
`*.pem` and `.env`, test keys are generated inside the sandbox, and the only committed keys are the
labelled public test keys in `spec/vectors/keys.json`.
