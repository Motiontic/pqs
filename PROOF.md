## Misuse made hard, a real FIPS mode, one keyset rule everywhere, and a threat model that tells the truth

An independent misuse review of the public API found 9 important issues and 10 nits. This loop fixes
them by making the misuse impossible or loud, not by documenting it. It adds a FIPS mode, and it
rewrites `docs/threat-model.md` so every claim is backed by code and a test. Spec: [SPEC.md](SPEC.md).

Stacked on Motiontic/pqs#18 (input limits). Lands before Motiontic/pqs#20 (harden-testing), which is stacked on this one.

### What changed
- **Secrets only on request.**
  - Python `keyset.dump(ks)` and Go `keyset.Marshal(ks)` now write the public form. Secrets need
    `dump(ks, secret=True)` / `keyset.MarshalSecret(ks)`, as TS already needed `{ secret: true }`.
  - Asking for secrets from a public keyset fails in every SDK.
  - Every caller is updated: CLI, use cases, drivers, docs and examples. The Python and Go
    quickstarts had been saving their "private" keyset with the call that now writes only the
    public form.
- **Go never prints secrets.**
  - `Key`, `Keyset`, every private-key type, the token key and webhooks `SigningKey` print
    `secret: <redacted>`. This holds under every `fmt` verb and through `slog`.
  - Secret bytes sit two pointers away from anything `fmt` can print, so a struct that holds a
    key, even in an unexported field, prints only an address.
- **One keyset rule in every SDK** ([spec/keyset.md](spec/keyset.md) §4.1):
  - valid UTF-8, no BOM;
  - exact member names, each appearing once per object at any depth;
  - `null` is never a value;
  - `pql_keyset` written exactly `0`;
  - `created` a real `YYYY-MM-DDTHH:MM:SS[.F]Z` time in years 0001–9999;
  - a keyset is all public or all private.

  The cross-SDK differential fuzzer (next PR) found five ways the SDKs disagreed, and the reviews
  found more. All of them are closed by this rule.
- **Replay and truncation protection cannot be lost by accident.**
  - The webhook `Verifier` and audit `verifyCall` require a replay cache.
  - Audit `verify` requires an anchor (length and head), or an explicit `unanchored`.
  - An anchor of length 0 now means "the log must be empty"; in 0.1 it skipped the check.
- **Smaller sharp edges:**
  - `keyset.add` keeps the primary key's suite, and so does `pql keys add`.
  - `seal_batch` needs a non-empty table, column and row on both seal and open.
  - Tokens need non-empty `iss`/`aud`, both when issuing and when checking. Python `check` now
    applies the same claim rules as TS and Go ([spec/tokens.md](spec/tokens.md) §1 now states them):
    it used to accept a signed token with an empty `jti` or `aud` element, or a numeric `sub`.
  - Ed25519 small-order public keys are refused by a constant-table compare. Wycheproof showed the
    engines disagree about them.
  - Secrets are cleared after use in Go, and zero-filled in TS where PQL owns the buffer.
  - CLI files are written 0600 through a temp file and a rename.
  - Python logs only the exception type from caller callbacks and iterators.
- **FIPS mode** (`fips.enable()` / `enabled()` in each SDK, or `fips: true` in the policy).
  - **Switch:**
    - It refuses to turn on outside the engine's FIPS 140-3 module, and turns on by itself inside
      it.
    - It cannot be turned off.
    - It re-checks the engine on every seal and open.
  - **Allowed operations:**
    - `seal`/`open` work with PQL-CNSA only (ML-KEM-1024, AES-256-GCM, HKDF-SHA384).
    - `seal_batch`, `stream` and `rotate` are refused, because their v0 record is PQL-DEFAULT.
    - Signatures, tokens, webhooks, audit and legacy verify stay available.
    - TLS uses SecP256r1MLKEM768.
  - **What it claims:** PQL is not itself validated. The docs say validation belongs to the engine
    vendor.
- **Threat model rewritten for 0.2.0.**
  - It removes the false claims: legacy gated by the policy, and zeroing "where the language
    allows" with no code behind it.
  - It adds limits, FIPS mode, the supply chain (including the missing npm/PyPI provenance), row
    binding with `seal_batch`, and how each language clears secrets.

### Testing
- **`make ci` passes locally** on the final commit (3273e7a). That covers lint (with `tsc`), unit,
  vectors, conformance, timing, fuzz and build. The first full run failed one statistical timing
  test while other jobs loaded the machine. The timing, fuzz and build steps then passed on an idle
  machine; the dudect harness fix in the next PR addresses that flakiness.
  - TS: 207 tests.
  - Python: 202 tests.
  - Go: 16 packages, run twice: normally, and under `GODEBUG=fips140=on`. The FIPS run is now part
    of `make unit`, so it runs in CI.
- **Tests for every rule in every SDK:**
  - each strict-parsing rule, with the exact inputs that used to diverge;
  - redaction for every key type, 11 `fmt` verbs, `slog`, and nested holders, with a control test
    proving the check catches a real leak;
  - FIPS refusals and allowances. Go runs them in real FIPS mode; TS and Python use a test-only
    engine hook gated by `PQL_TEST_HOOKS=1`.
- **Cross-SDK agreement:** the differential fuzzer from the next PR, run against this code, agrees
  on every seed that used to fail.
- **Independent fresh-context reviews, three rounds:**
  - **Misuse review of the 0.1 API** (before the build): 9 important, 10 nits. All are fixed; they
    are the reason for this PR.
  - **Correctness and security reviews of the build** (cd1d345): 4 important and 6 nits, then 3
    important and 8 nits. All important findings are fixed in b24ea1b. Four nits are closed with a
    reason:
    - Go open paths say "open failed" without naming FIPS mode (the Go error style, and no oracle).
    - The Go audit anchor failure is a `Result`, not an error (idiomatic Go; same rule).
    - A hand-built Go `Policy{}` skips `Load`'s checks (documented on the type).
    - A long-lived TS `Sealer`/`Opener` keeps its data key until GC (the threat model says so).
  - **Re-review of the fixes** (b24ea1b): it confirmed each fix by probing, not by reading.
    - 134 hand-built keyset files gave the same result in all three SDKs.
    - Every private key type was printed with 16 `fmt` verbs and through `slog`, with no leak.
    - The FIPS engine re-check was exercised with the engine turned off mid-run.
    - It found 1 important issue (Python `check` skipped the claim rules) and 4 nits: a zero-value
      Go webhook `SigningKey` panicking, the `TokPriv` type change missing from the CHANGELOG, a
      misleading Python FIPS open message, and stale docstrings. All are fixed in 3273e7a.
- **Witness: 8/8 use cases pass** against real PostgreSQL and MinIO
  ([report](https://app.witness.motiontic.com/d/PQS-19/report/2)).
  - The first run failed uc7. Its "edited log entry" check still called `pql audit verify` with no
    anchor, and this PR makes the anchor required. The SDK's own verify did name the edited entry.
  - Fixed in a244083: the check now passes the good log's length and head. The edit is still
    named as the first bad entry.

### Risk
- **Breaking API changes, so this ships in 0.2.0.** All are listed in CHANGELOG `Unreleased`:
  - `dump` / `Marshal` write the public form.
  - Replay caches and audit anchors are required.
  - `add` keeps the keyset's suite and refuses a public keyset.
  - Keyset parsing is stricter.
  - Tokens need non-empty `iss`/`aud`.
  - `seal_batch` needs a full context.
  - Go `TokPriv` becomes a PQL type.
  - `policy` with `fips: true` fails outside FIPS mode.
- **Keyset files some SDKs accepted before may no longer load.** That covers duplicate names, BOMs,
  `-0`, and odd `created` values. PQL never wrote such files.
- **Needs a human reviewer** (`gloop risk`):
  - `spec/keyset.md` (§4.1 strict parsing, mixed keysets, `add` suite, serialization default);
  - `spec/tokens.md` (§1 claim rules, now enforced by `check` in every SDK);
  - the seal and sign paths in all three SDKs (secret clearing and the FIPS choke points);
  - `internal/composite` (the Ed25519 small-order table).
- **Unchanged:** envelope, signature and token bytes. The spec vectors and the cross-language
  matrix pass as they are.

### How to revert
`git revert` the merge commit. No data migration is involved, and nothing is stored differently. The
only data this loop rejects is keyset files that break §4.1, and those were never written by PQL.
