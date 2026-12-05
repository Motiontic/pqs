# Loop legacy-policy: legacy JWT verification is off unless the policy turns it on

## Goal
`pql.policy.yaml` has a `legacy` field (`verify-only` | `deny`), but nothing reads it: the classical
JWT verifier (`legacy.verifyJwt` / `legacy.verify_jwt` / `legacy.VerifyJwt`) checks RS256 and ES256
tokens whatever the policy says. Python also defaults `legacy` to `verify-only`, while TS and Go
default to `deny`. The user chose the stronger behavior: **the default is `deny` everywhere, and
the legacy verifier refuses to run unless the policy in effect says `legacy: verify-only`.**

Stacked on Motiontic/pqs#20 (`feat/harden-testing`). Lands after it.

## API (identical shape in all three SDKs)
The legacy verify call takes the policy as a new option, next to `iss` and `aud`:

- TS: `legacy.verifyJwt(token, keys, { iss, aud, now?, policy })`
- Python: `legacy.verify_jwt(token, keys, *, iss, aud, policy=None, now=None)`
- Go: `legacy.VerifyJwt(token, keys, legacy.Options{Iss, Aud, Now, Policy})`, with `Policy *policy.Policy`

Unless `policy.legacy` is exactly `verify-only`, the call refuses before it reads the token or the
keys. A missing policy (`undefined` / `None` / `nil`) counts as the default, which is `deny`.
The policy must be the SDK's own policy type: Python checks `isinstance(policy, Policy)` and that
`legacy` is a real `str`; Go takes `*policy.Policy`. TS has no nominal types, so it accepts only
an own `policy` property holding an object made by `policy.parse` / `policy.load` (tracked in a
`WeakSet`, exposed read-only as `policy.isLoaded(p)`): a hand-built literal or a polluted
`Object.prototype` cannot turn verification on (security review finding).
- TS throws `PQLError` (TS has no separate policy error class; it is never `PQLVerifyError`).
- Python raises `PolicyError`.
- Go returns an error wrapping `pql.ErrPolicy` (never `pql.ErrVerify`).

The refusal depends only on the application's own configuration, never on the token, so it is not
an oracle. It is a different error from a bad token on purpose: an operator must see "legacy is
off", not "token invalid".

Why an explicit argument rather than reading `pql.policy.yaml` inside the call: no SDK keeps a
process-wide policy today, `policy.load` needs a source in Python and Go, and a hidden file read
on every token check would depend on the working directory. The app already loads its policy at
startup (`docs/migration.md` §2), so it passes that object in.

`loadJwks` / `load_jwks` / `LoadJWKS` stay ungated: loading public keys reads nothing classical
and is needed by the Wycheproof runners and by tooling. No call path can verify a classical
token without the policy check.

## Acceptance
1. **Python default is `deny`.** `Policy.legacy` defaults to `"deny"`, so `policy.DEFAULT.legacy`
   and a policy file with no `legacy` key both give `deny`, as in TS (`DEFAULTS.legacy`) and Go
   (`Default()`). The policy tests in all three SDKs assert that default.
2. **Enforcement in all three SDKs**, with the API above.
3. **Tests in each SDK:**
   - an explicit `legacy: deny` policy refuses with the policy error;
   - no policy, and the default policy, refuse with the policy error;
   - a policy parsed from `legacy: verify-only` verifies exactly as before (all existing legacy tests
     pass it);
   - the refusal happens before the token is parsed and before the keys are used (a malformed or
     oversized token, or bad keys, with a deny policy still get the policy error, not the verify
     error);
   - TS: a hand-built object and a polluted `Object.prototype` are refused;
   - `tokens.check` still rejects RS256 and ES256 tokens, even with a `verify-only` policy loaded.
4. **Callers updated:** the fuzzers (TS, Python, Go), the limit tests, the FIPS tests and the
   uc1-login API (the only use case that calls the PQL legacy verifier; uc8-migration verifies
   old tokens with its own seeded legacy app) pass a `verify-only` policy. uc1 loads it from a
   `pql.policy.yaml` next to the service. Witness 8/8 still passes.
5. **Docs and spec say what the code does:** `docs/threat-model.md` (enforced fields, the legacy
   bullet), `docs/migration.md` §2 and §4, `spec/suites.md` §5, `spec/tokens.md` (the legacy
   pointer), `fuzz/README.md`, the policy module headers, `CHANGELOG.md` (breaking: the legacy
   verifier needs a `verify-only` policy; Python default changed).
6. `make ci` passes locally, and fresh-context review plus security review converge.

## Not in scope
Enforcing `suite`, `rotate_every` or `cbom`. Gating `loadJwks`. The public docs site, which the
parent session updates once this lands.
