# uc1: PQ login tokens: Node issues, Python verifies

Owner: L05-tokens-login. Status: active.

Services: `uc1-login` (node, `login.js`, port 8101), `uc1-api` (python, `api.py`, port 8102).

- `uc1-login` issues ML-DSA-65 JWS tokens with `pqlock.tokens` (spec/tokens.md): bearer mode
  (token in the body) or reference mode (a `pqlr.<32-byte id>` cookie, `HttpOnly; Secure;
  SameSite=Lax`; the signed token stays in the login service's store under SHA-256(id)). It also
  plays the pre-migration identity provider (ES256 via plain `node:crypto`, not PQL).
- `uc1-api` verifies with `pqlock.tokens.check` / `check_reference` (fetching the public token keyset
  and, for cookies, the stored token from `uc1-login`; the full check always runs in the API), and
  accepts old ES256 tokens through `pqlock.legacy.verify_jwt` (turned on by `legacy: verify-only` in
  this service's `pql.policy.yaml`) as **read-only** sessions
  (`POST /notes` returns 403 for them).

All keys are generated at startup and kept in memory. The demo account (`alice`) is test-only;
`PQL_UC1_DEMO_PASSWORD` overrides its password for both the service and the scenario.

Checks (`scenario.mjs`):
- login ok
- forged token fails (attacker keyset, attacker signature under the real kid, alg none, HS256
  key confusion, ES256 by an unknown key)
- edited token fails (claims, signature bit flip/truncation, header)
- expired token fails
- cookie < 4 KB (reference mode), plus guessed id / bearer-as-cookie / logout
- legacy ES256 accepted read-only (and edited or alg:none legacy tokens rejected)

Run locally: start both services (`scripts/run.sh node usecases/uc1-login/login.js`,
`scripts/run.sh python3 usecases/uc1-login/api.py`), start the harness with
`PQL_UC1_LOGIN_URL` / `PQL_UC1_API_URL` set, and call `/run/uc1`.
