# Loop threat-model-fips: make misuse hard, add a real FIPS mode, tell the truth in the threat model

## Goal
An independent misuse review of the public API found 9 important issues and 10 nits. This loop fixes
them by making the misuse impossible or loud, not by documenting it. It adds a FIPS mode that
restricts PQL to FIPS-approved algorithms running inside the engine's FIPS 140-3 module. And it
rewrites `docs/threat-model.md` so every claim in it is true and tested.

Stacked on `feat/harden-limits`. Ships in 0.2.0 with it (API changes below are breaking and listed
in CHANGELOG).

## Owns
`packages/ts`, `packages/py`, `packages/go` (incl. `packages/go/cli`), `cli/`, `docs/`, `README.md`,
`packages/*/README.md`, `spec/keyset.md` (serialization default, mixed keysets, `add` suite, §4.1 strict parsing), `CHANGELOG.md`,
`usecases/` (callers of changed APIs only), `conformance/drivers/` (callers only).

## Acceptance: misuse fixes (all three SDKs unless noted)
1. **Go never prints secrets.** `Key`, `Keyset` (internal/core) and webhooks `SigningKey` implement
   `fmt.Formatter` (covers `%v %+v %#v %s`), `String`, `GoString` and `slog.LogValuer`, printing kid,
   suite, status and `secret: <redacted>` only. A test prints each with every verb and `slog` and
   asserts no secret byte (hex or base64url) appears.
2. **Secrets only on explicit request.** Serializing a keyset writes the public form unless the
   caller opts in: TS `serialize(ks, {secret: true})` (already), Python `dump(ks, secret=True)`, Go
   `keyset.MarshalSecret(ks)` (`Marshal` writes the public form). All callers (CLI `keys`,
   use cases, drivers, docs) updated. `spec/keyset.md` states the rule.
3. **Keysets are either public or private, and parse the same everywhere.** Loading a keyset where
   some keys have secrets and some do not fails in every SDK (Go already does). All SDKs follow
   `spec/keyset.md` §4.1, the strict parsing rules: valid UTF-8 without a BOM, exact case-sensitive
   member names that appear once per object, no `null` values, the integer literal
   `pql_keyset: 0`, and a strict, calendar-valid `created` (year 0001–9999). The cross-SDK
   differential fuzzer (loop harden-testing, stacked on this one) checks this rule.
4. **`keyset.add` keeps the keyset's suite.** With no suite given, `add` (and `pql keys add`) uses
   the primary key's suite, never PQL-DEFAULT.
5. **Secrets are cleared where the language allows.** Go: shared secrets, DEKs and seed expansions
   in `internal/core` seal/open and X-Wing / the PQL-HIGH combiner are cleared (`clear`) as soon as
   they are used. TS: `seal`/`open` fill the shared secret and DEK buffers with zeros after use.
   Python cannot; the threat model says so. The claim in the threat model matches the code.
6. **Webhook replay protection cannot be lost by accident.** `Verifier` requires a replay cache
   argument (no private default cache), like the one-shot `verify` already does.
7. **Audit fails closed by default.** `verifyCall` requires a replay cache. Log `verify` requires
   an anchor (expected length and head) unless the caller passes an explicit `unanchored: true` /
   `unanchored=True` / `Anchor{Unanchored: true}`.
8. **Tokens.** Go `Check` rejects empty `Iss`/`Aud` in `CheckOptions`; Python `issue` validates
   the same claims as TS and Go.
9. **Field encryption is bound to its row.** `seal_batch` rejects an empty context (Go zero value,
   `''`). README and quickstarts teach `seal_batch` with a row context for database fields, and say
   plainly that a bare `seal` envelope can be moved between rows (no wire change).
10. **Smaller sharp edges.**
    - CLI files that receive plaintext or secrets are created with mode 0600, and an existing file's
      mode is reset to 0600 before writing.
    - Python debug logs record only the exception type from caller store callbacks, never `%r`.
    - **Ed25519 small-order public keys are rejected at import in every SDK.** Wycheproof showed
      Node's OpenSSL rejects them while pyca and Go accept them, so the same composite key gave
      different answers. Each SDK compares the 32-byte key, with the sign bit masked, against the
      fixed list of small-order encodings (libsodium's blocklist, canonical and non-canonical).
      This is a constant-table compare, not curve math. (The Wycheproof runners that expect this
      live in loop harden-testing.)
    - **Tokens:** `iss` and `aud` are non-empty in every SDK, both in issued claims and in the
      expected values `check` takes.
11. **Docs.**
    - The Python quickstart installs `pqlock`; it still says `pql`, which is a typosquat risk.
    - `migration.md` no longer points Python users at the `tls` stub.

## Acceptance: FIPS mode
12. **One switch per SDK.** TS `fips.enable()` / `fips.enabled()` exported from `pqlock`; Python
    `pqlock.fips.enable()` / `enabled()`; Go package `fips` with `Enable() error` / `Enabled() bool`.
    - `enable()` fails unless the engine's FIPS module is active: Node `crypto.getFips() === 1`,
      pyca `is_fips_enabled()`, Go `crypto/fips140.Enabled()`.
    - FIPS mode turns on automatically when the engine is already in FIPS mode at import/first use.
    - A policy with `fips: true` calls `enable()`. In Go this also makes `fips: true` enforced; today
      it is parsed and ignored.
    - It cannot be turned off once on.
13. **Approved algorithms only.** In FIPS mode:
    - Sealing operations refuse any key whose suite is not PQL-CNSA (ML-KEM-1024, AES-256-GCM,
      HKDF-SHA384). This covers `keyset.create`/`add` for purpose `seal`, `seal`/`open`,
      `seal_batch`, `stream`, `rotate`, and the CLI. PQL-DEFAULT uses X25519 and PQL-HIGH a
      non-standard KEM combiner.
    - Signatures (all suites: ML-DSA with Ed25519 or ECDSA P-384), tokens (ML-DSA-65), webhooks
      (ML-DSA-44), audit and legacy verify (RS256, ES256) are allowed, because every algorithm in
      them is FIPS-approved.
    - The TLS helpers refuse `X25519MLKEM768` and use `SecP256r1MLKEM768` (or fail if the engine
      lacks it).
    - Refusals use the module's normal error type, with a message naming FIPS mode.
14. **Tests.**
    - Go runs its test suite once more with `GODEBUG=fips140=on` in `make unit`. FIPS-mode tests
      assert the restrictions, and normal tests skip only what FIPS mode refuses.
    - TS and Python test the restriction logic through a test-only engine-state override (not
      exported from the package entry point), since CI engines have no FIPS provider.
15. **Honest claims.** Docs say PQL restricts itself to approved algorithms and refuses to run
    outside the engine's FIPS module. FIPS 140-3 validation belongs to the engine vendor (OpenSSL's
    FIPS provider, the Go Cryptographic Module); PQL itself is not a validated module.

## Acceptance: threat model
16. `docs/threat-model.md` is rewritten for 0.2.0. Every claim must be backed by code and a test,
    or removed. It adds:
    - input limits;
    - the new testing (Wycheproof, fuzz targets, differential fuzzing, ClusterFuzzLite);
    - FIPS mode;
    - supply chain: signed CLI releases, a pinned CI, and what is still missing (npm/PyPI
      provenance);
    - envelope substitution between rows, and the `seal_batch` answer to it;
    - how secrets are cleared in each language.

    It removes the false claims: policy-gated legacy (legacy is its own opt-in module), and
    zeroing "where the language allows" without code behind it.
17. `make ci` green, including Go under `GODEBUG=fips140=on`. Witness 8/8. Review and security
    review converge.

## Not in this loop
Context-bound `seal` (a wire-format change): proposed for 0.3.0. Unexporting Go keyset fields.
Token TTL and webhook tolerance caps.
