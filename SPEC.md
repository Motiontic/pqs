# Loop release-blockers: license, security policy, real UC2/UC3 services

## Goal
Fix the release blockers in one PR with a Witness verdict. Nothing is published, and the repo
stays private.

## Acceptance
1. **License.** Apache-2.0 `LICENSE` plus a `NOTICE` at the repo root, with copies in
   `packages/{ts,py,go}`, so the npm tarball, the Python sdist/wheel and the Go module each carry
   it. Set `"license": "Apache-2.0"` in `packages/ts/package.json`, and `license = "Apache-2.0"`
   with `license-files` in `packages/py/pyproject.toml` (PEP 639). `"private": true` stays, and the
   human removes it in the release commit (`docs/release.md`).
2. **Go module path.** Decided: keep `github.com/Motiontic/pqs/packages/go`. The GitHub repo stays
   `Motiontic/pqs` (Witness can't follow repo renames), so that is the path that resolves, and the
   Witness project is unchanged. Only true leftovers are fixed: wrong-repo links (none found), the
   local remote (already `Motiontic/pqs.git`), and text that still calls the product "PQS". The
   README says the Go path keeps "pqs" on purpose. `go list ./...` and the Go vectors pass.
3. **Security policy.** `SECURITY.md` covers private reporting (GitHub private vulnerability
   reporting, plus an email placeholder), supported versions (0.1.x preview), a 90-day disclosure
   window and scope. The "unaudited preview, not for production data until audited" notice also
   goes at the top of `README.md` and in the npm and PyPI package descriptions. `docs/threat-model.md`
   points to `SECURITY.md`.
4. **Real services for UC2 and UC3.** No embedded Postgres and no in-process S3: the fallbacks
   are removed, not just hidden behind a flag. In the Witness deployment:
   - `uc2-postgres` runs a real PostgreSQL 19 server, using pinned binaries checked against the
     Maven Central sha256. It listens on 127.0.0.1:5433 with scram-sha-256 auth, and the password
     is the Witness secret `PGPASSWORD`. uc2 connects through `DATABASE_URL`.
   - `uc3-minio` runs a real MinIO server, built from source at the commit of a pinned release tag
     (MinIO publishes no binaries any more). Its root credentials are the Witness secrets
     `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. uc3 connects through `S3_ENDPOINT`.
   - Each scenario gains a check: "runs on a real Postgres server" (the server version, from both
     uc2 and the postgres service) and "runs on a real MinIO server" (the S3 `Server` header).
5. `pqlock` is confirmed unclaimed on npm and PyPI, and the result goes in the PR.

## Done
`make ci` passes. The PR is green in Witness: all 8 use cases pass, and the logs show UC2 and UC3
using the real servers. The verdict is recorded. The PR is not merged.
