# Releasing

v0.1.0 ships three packages from one commit on `main`:

| Package | Registry | Version source | Name |
|---|---|---|---|
| TypeScript | npm | `packages/ts/package.json` | `pqlock` |
| Python | PyPI | `packages/py/pyproject.toml` | `pqlock` |
| Go | module proxy via tag | git tag `packages/go/v0.1.0` | `github.com/Motiontic/pqs/packages/go` |

## Dry run (no credentials, nothing published)

    make release-dry-run          # scripts/ci/release.sh

1. Checks that the TS and Python versions equal `VERSION` (default 0.1.0).
2. `npm pack --dry-run` in `packages/ts`: lists the tarball; fails if tests, `.key`, `.pem` or
   `.env` files would ship (`files` in package.json excludes `*.test.ts` and `test/`).
3. Builds the Python sdist and wheel in a temporary venv (`python -m build`), lists both, fails on
   key or env files.
4. `go mod verify`, `go list ./...`, then creates the annotated tag `packages/go/v0.1.0` locally,
   prints it with `git tag -n`, and **deletes it again** (`PQL_KEEP_TAG=1` keeps it). Nothing is
   pushed.

## The real release (a human does this, after the L11 PR is merged)

1. On the merge commit on `main`: `make ci` green, all 8 use cases pass on a fresh
   `witness base-deploy`.
2. `PQL_KEEP_TAG=1 make release-dry-run`, review the listings, then `git push origin packages/go/v0.1.0`.
3. npm: `packages/ts/package.json` is `"private": true` on purpose; remove it in the release
   commit (the `Apache-2.0` license field and the LICENSE/NOTICE files are already in place), then
   `npm publish --access public`. Fill in the email placeholder in `SECURITY.md` first.
4. PyPI: `python -m build packages/py && twine upload dist/*` with a scoped API token.
5. Sign the release artifacts with the release keyset: `pql sign --release -k release.key FILE`
   (`usecases/uc4-release-signing`), publish the `.pqlsig` next to each file.
