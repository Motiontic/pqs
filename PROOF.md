## Legacy JWT verification is off unless the policy says `legacy: verify-only`

`pql.policy.yaml` had a `legacy` field (`verify-only` | `deny`) that nothing read: the classical
RS256/ES256 verifier ran whatever the policy said, and Python defaulted to `verify-only` while TS
and Go defaulted to `deny`. The user chose the stronger behavior: **`deny` is the default in every
SDK, and the legacy verifier refuses to run unless the app passes a policy that says
`legacy: verify-only`.** Spec: [SPEC.md](SPEC.md).

Stacked on Motiontic/pqs#20 (harden-testing), which is stacked on #19 and #18. Lands after them.

### The API (same shape in all three SDKs)
The legacy verify call takes the app's policy next to `iss` and `aud`:

| SDK | Call | Refusal |
|---|---|---|
| TS | `legacy.verifyJwt(token, keys, { iss, aud, now?, policy })` | `PQLError` (never `PQLVerifyError`) |
| Python | `legacy.verify_jwt(token, keys, *, iss, aud, policy=None, now=None)` | `PolicyError` (not a `VerifyError`) |
| Go | `legacy.VerifyJwt(token, keys, legacy.Options{Iss, Aud, Policy, Now})` | `legacy.ErrLegacyOff`: `errors.Is` matches `pql.ErrPolicy`, never `pql.ErrVerify` |

- **Off unless the policy says `verify-only`.** Unless `policy.legacy` is exactly `verify-only`,
  the call refuses before it reads the token or the keys. No policy counts as the default,
  which is `deny`.
- **Why the app passes the policy in.** It is an explicit argument rather than a hidden read of
  `pql.policy.yaml`. No SDK keeps a process-wide policy, a file read on every token check would
  depend on the working directory, and apps already load the policy at startup
  (docs/migration.md §2).
- **Only the SDK's own policy type is accepted.**
  - Python: a `Policy` whose `legacy` is a real `str`.
  - Go: `*policy.Policy`.
  - TS has no nominal types, so it accepts only an own `policy` property holding an object made
    by `policy.parse` / `policy.load`. `policy.isLoaded(p)` reports whether an object is one.
  - So a hand-built literal or a polluted `Object.prototype` cannot turn verification on.
- **Not an oracle, and loading keys is unchanged.** The refusal depends only on the app's
  configuration, never on the token, so it reveals nothing to an attacker. `loadJwks` stays
  ungated: loading public keys verifies nothing.

### What changed
- **Python:** `Policy.legacy` defaults to `deny`, so `policy.DEFAULT` and a policy file with no
  `legacy` key both deny.
- **TS, Python, Go:** the legacy verifier enforces the policy.
- **Callers:** the three fuzzers, the limit tests, the FIPS tests and the uc1-login API pass a
  `verify-only` policy.
  - uc1 loads it from a new `usecases/uc1-login/pql.policy.yaml`.
  - uc1 is the only use case that calls PQL's legacy verifier. uc8 verifies old tokens with its
    own seeded legacy app.
- **Docs and spec:** `docs/threat-model.md`, `docs/migration.md` §2 and §4, `spec/suites.md` §5,
  `spec/tokens.md`, `README.md`, `fuzz/README.md`, the policy module headers and `CHANGELOG.md`
  (breaking API) now say that the default is deny and that the verifier enforces it.

### Testing
- **`make ci` passes locally on d001311**: lint, unit, vectors, conformance, timing, fuzz and
  build.
  - TS: 235 tests. Python: 227 tests. Go: every package, normally and under
    `GODEBUG=fips140=on`.
  - Differential fuzzer: 92,400 inputs; TS, Python and Go agreed on every one.
- **New tests in each SDK:**
  - Each refusal case gets the policy error: no policy, the default policy, an empty policy file,
    explicit `deny`, a zero or empty policy, and the wrong-case `Verify-Only`.
  - The refusal comes before the token is read (a malformed or oversized token gets the policy
    error) and before the keys are used (bad keys get the policy error).
  - A parsed `verify-only` policy verifies exactly as before. Every existing legacy test now
    passes one.
  - `tokens.check` rejects RS256 and ES256 tokens even with `verify-only` loaded.
  - TS: a hand-built object and a polluted `Object.prototype` (`policy` or `legacy`) are refused.
  - Python: a `str` subclass whose `__eq__` always returns true is refused.
  - All three policy test suites assert the `deny` default.
- **Mutation-checked.** Each mutation below makes its tests fail; the code was restored afterwards.
  - The policy check removed, in each SDK.
  - The Python default set back to `verify-only`.
  - The TS own-property check removed, and the TS parsed-policy check removed.
  - The Python `str` type check removed.
- **Independent fresh-context reviews:**
  - **Correctness** (cf71c90): no important findings, 5 nits.
    - The refusal message wrongly said "the policy says deny" when no policy was passed.
    - Go printed an "invalid policy" prefix.
    - Untested: refusal before the keys are used, and the Python wrong-case policy.
    - The `tokens.check` test covered ES256 only.
    - README and threat-model wording implied the SDK reads the file.
    - All fixed in d001311.
  - **Security** (cf71c90): 1 important finding and 3 nits.
    - Important: in TS, a polluted `Object.prototype.policy` or `.legacy` turned the gate on.
      Fixed in d001311 (only an own property holding a parsed policy counts).
    - Nits: developer-built policies opt in on purpose, which is by design; the refusal is not an
      oracle; `spec/` needs a human (flagged below).
  - **Re-review** (d001311): nothing important remains.
    - Its probes found no bypass of the TS check: Proxy, `Object.create`, `structuredClone` and
      frozen policies were all refused.
    - Nits: `policy.isLoaded` is now public (documented in SPEC and CHANGELOG).
      `WeakSet.prototype.has` could be replaced by code already running in the process (not
      ordinary pollution, so out of scope). One redundant test case.
- **Witness: 8/8 use cases pass** against real PostgreSQL and MinIO
  ([report](https://app.witness.motiontic.com/d/PQS-21/report/1)). uc1 reads old ES256 tokens
  through the `verify-only` policy end to end.

### Risk
- **Breaking change for apps that read old tokens.** `verifyJwt` now refuses until the app
  passes a `verify-only` policy. Before 0.2 this is allowed, and the CHANGELOG says how to opt in.
  Apps that never call the legacy verifier are unaffected.
- **Python apps that relied on the `verify-only` default** must now set it explicitly. Nothing
  read the field before, so only the value changes.
- **Needs a human reviewer** (`gloop risk`):
  - `spec/suites.md` §5 and `spec/tokens.md`: prose describing the gate. No wire-format change.
  - The legacy verifier in `packages/*/legacy`: the verify path, though no crypto changed.
- **Follow-up, found in review, not part of this PR:** `tokens.check` and `legacy.verifyJwt` in
  TS read `opts.now` through the prototype chain. A polluted `Object.prototype.now` could move
  the verification clock. This was already true before this change. Reading `now` only as an
  own property would close it.

### How to revert
`git revert` the merge commit. The legacy verifier then ignores the policy again, and Python's
default goes back to `verify-only`. No wire format or stored data is involved.
