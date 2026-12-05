# Releasing

A release ships from one commit on `main`:

| Artifact | Where | Version source | Name |
|---|---|---|---|
| Node.js SDK | npm | `packages/ts/package.json` | `pqlock` (compiled `dist/`, built by `prepack`) |
| Python SDK | PyPI | `packages/py/pyproject.toml` | `pqlock` |
| Go SDK | module proxy, via tag | git tag `packages/go/vX.Y.Z` | `github.com/Motiontic/pqs/packages/go` |
| CLI | GitHub Release `vX.Y.Z` | `scripts/release-cli.sh X.Y.Z` | `pql_X.Y.Z_<os>_<arch>`, `SHA256SUMS`, `.pqlsig` |

## Dry run (no credentials, nothing published)

    make release-dry-run          # scripts/ci/release.sh; CI runs it on every PR

1. **Versions:** the TS and Python versions must equal `VERSION` (default 0.1.0).
2. **npm:**
   - `npm pack` builds `dist/` and checks that the tarball has `dist/index.js` and
     `dist/index.d.ts`, with no `.ts` sources, tests, keys or `.env` files.
   - It then **installs the tarball into an empty project** and runs
     `scripts/ci/smoke/smoke.mjs` (seal/open, sign/verify, tokens).
3. **PyPI:**
   - It builds the sdist and the wheel and lists their contents. Key and env files fail the step.
   - It then **installs the wheel into a fresh venv** and runs `scripts/ci/smoke/smoke.py` from
     outside the repo.
4. **Go:** it runs `go mod verify` and `go list ./...`, then creates the annotated tag
   `packages/go/vX.Y.Z` locally and **deletes it again**. Set `PQL_KEEP_TAG=1` to keep it.

## The release (done from a maintainer's machine)

Do these steps in order. From step 4 on, work on a clean checkout of the release tag (the CLI
build refuses anything else):

    git switch --detach vX.Y.Z && [ -z "$(git status --porcelain)" ] && make ci

1. **Green.**
   - `make ci` and `make release-dry-run` pass.
   - GitHub CI is green.
   - All 8 use cases pass on a fresh `witness base-deploy`.
2. **Public repository** (first release only; before publishing, so the links on the npm and PyPI
   pages work):
   - Set the visibility to public: `gh repo edit Motiontic/pqs --visibility public`.
   - Turn on private vulnerability reporting. `SECURITY.md` and the issue-template link depend
     on it.
   - Turn on secret scanning with push protection, Dependabot alerts and Dependabot security
     updates.
   - Protect `main`: no force-push or deletion, changes only through a PR, and the `make ci` check
     required.
   - Set the repo description and topics.
3. **Tags:**

       git tag -a vX.Y.Z -m "PQL vX.Y.Z"
       git tag -a packages/go/vX.Y.Z -m "PQL Go SDK vX.Y.Z"
       git push origin vX.Y.Z packages/go/vX.Y.Z

4. **CLI archives**, signed with the private release keyset. It is kept outside the repo and
   backed up offline; its public half is `release/pql-release.public.json`.
   `scripts/release-cli.sh` signs only a clean tree at tag `vX.Y.Z`:

       PQL_RELEASE_KEY=~/.config/pql/release-signing.keyset.json scripts/release-cli.sh X.Y.Z
       gh release create vX.Y.Z dist/cli-X.Y.Z/* --title "PQL vX.Y.Z" --notes-file <section of CHANGELOG.md>

5. **npm**, with the maintainer logged in (`npm login`, with 2FA). `prepack` runs `tsc`, so the
   dev dependencies must be installed first:

       cd packages/ts && npm ci && npm publish --access public

6. **PyPI**, with twine ≥ 6.1 (needed for Metadata 2.4 / License-Expression). Use a token in
   `~/.pypirc`, scoped to the `pqlock` project after the first upload:

       python -m build --outdir dist/py packages/py && twine check dist/py/* && twine upload dist/py/*

7. **Verify from the public registries**, in an empty directory:
   - `npm install pqlock`, `pip install pqlock` and `go get …@vX.Y.Z`;
   - run `scripts/ci/smoke/smoke.mjs` and `scripts/ci/smoke/smoke.py` against them;
   - download one CLI archive and run `pql verify --release` on it.

   macOS marks browser downloads as quarantined, and the binaries are not notarized. After
   verifying, remove the flag with `xattr -d com.apple.quarantine pql`.

## After a release

- Bump the versions in `packages/ts/package.json` and `packages/py/pyproject.toml` in the next
  PR that changes the API.
- Start a new `## [Unreleased]` section in `CHANGELOG.md`.
