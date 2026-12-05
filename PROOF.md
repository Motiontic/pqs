## Release v0.2.0: bump versions, date the CHANGELOG

`main` now holds #18 to #21: input limits, misuse resistance and FIPS mode, Wycheproof and
differential fuzzing, and the legacy policy gate. The CHANGELOG already said these ship as 0.2.0,
because some inputs that 0.1.0 accepted are now rejected and the API changed. This PR prepares
that release. **It publishes nothing.** The publish steps below need the maintainer's npm 2FA,
PyPI token and offline release signing key. Spec: [SPEC.md](SPEC.md).

### What changed
- **Versions are 0.2.0:**
  - `packages/ts/package.json` and its lockfile;
  - `packages/py/pyproject.toml`;
  - the `VERSION` default in `scripts/ci/release.sh`;
  - the CBOM tool version (`cli/cbom/cbom.go`).
- **CHANGELOG:** `[Unreleased]` is now `[0.2.0] - 2026-12-05`. Its two `Security` sections are
  joined into one, a new empty `[Unreleased]` sits above it, and the compare and tag links are
  added. If you publish on a later day, change the date before merging.
- **Docs say 0.2.0** where they name the current release:
  - the Go install lines (`@v0.2.0`);
  - the README status line;
  - the docs index;
  - `docs/release.md`, `release/README.md` and the `release-cli.sh` usage examples;
  - the bug-report template placeholder;
  - the "unaudited preview" banner in the README, `SECURITY.md` and the three package READMEs
    (the npm and PyPI pages are built from the package READMEs).
- **`SECURITY.md` supports 0.2.x only.** Security fixes go to the latest 0.2.x release, and 0.1.x
  is no longer supported. This follows the existing rule (latest preview line only). If you
  want 0.1.x to keep getting fixes for a while, say so before merging.
- **Left as they are:** sample payloads such as `"release v0.1.0"` in examples and tests are data,
  not the version. The CHANGELOG history also keeps 0.1.0.

### Testing
- **`make ci` passes locally on ad26d79**: lint, unit, vectors (148/148, Go 76/76), conformance,
  Wycheproof, timing, fuzz and build.
  - Differential fuzzer: TS, Python and Go agreed on every input (open 45,177, verify 45,046,
    check 11,277, load 17,500).
- **`make release-dry-run` passes on ad26d79**:
  - TS, Python and the expected version all read `ts=0.2.0 py=0.2.0 want=0.2.0`.
  - `pqlock-0.2.0.tgz` packs, installs into an empty project and passes the npm smoke test
    (seal/open, sign/verify, tokens).
  - The sdist and wheel `pqlock-0.2.0` build, install into a fresh venv and pass the PyPI smoke
    test.
  - Go: `go mod verify` passes, every package lists, and the tag `packages/go/v0.2.0` resolves to
    ad26d79. The tag was then deleted; nothing was pushed.
- **Fresh-context review** of the diff and of the publish commands below: 3 important findings,
  all fixed.
  - The preview banner still said 0.1.x.
  - `SECURITY.md` still listed 0.1.x as the supported version.
  - The Witness line was a placeholder.

  It also checked the publish commands against `docs/release.md` and `scripts/release-cli.sh`
  (the `dist/cli-0.2.0/` output directory, the tag names, the awk that extracts the release
  notes) and the CHANGELOG merge. Nothing else was found. One nit fixed: the example version in
  `release-cli.sh`.
- **Witness: 8/8 use cases pass** on ceda9eb against real PostgreSQL and MinIO
  ([report](https://app.witness.motiontic.com/d/PQS-22/report/1)). The conformance matrix and the
  differential check also pass there.
- **GitHub CI on ceda9eb:** `make ci`, fuzz, fuzz (address), timing and CodeQL all pass.

### How to publish (after this merges)
This follows [docs/release.md](docs/release.md). Run everything on the squash-merge commit.

1. **Check the merge commit is green.**

       git fetch origin && git switch --detach origin/main
       make ci && make release-dry-run

2. **Tag it, and push the tags:**

       git tag -a v0.2.0 -m "PQL v0.2.0"
       git tag -a packages/go/v0.2.0 -m "PQL Go SDK v0.2.0"
       git push origin v0.2.0 packages/go/v0.2.0
       git switch --detach v0.2.0

3. **Build and sign the CLI**, with your release key, and create the GitHub Release:

       PQL_RELEASE_KEY=~/.config/pql/release-signing.keyset.json scripts/release-cli.sh 0.2.0
       awk '/^## \[0.2.0\]/{f=1;next} /^## \[0.1.0\]/{f=0} f' CHANGELOG.md > "$TMPDIR/notes-0.2.0.md"
       gh release create v0.2.0 dist/cli-0.2.0/* --title "PQL v0.2.0" --notes-file "$TMPDIR/notes-0.2.0.md"

4. **Publish to npm** (you enter the 2FA code):

       cd packages/ts && npm ci && npm publish --access public && cd ../..

5. **Publish to PyPI**, with your scoped token in `~/.pypirc`:

       python -m build --outdir dist/py packages/py && twine check dist/py/* && twine upload dist/py/*

6. **Verify from the registries**, in an empty directory:
   - `npm install pqlock@0.2.0`, `pip install pqlock==0.2.0`, and
     `go get github.com/Motiontic/pqs/packages/go@v0.2.0`;
   - run `scripts/ci/smoke/smoke.mjs` and `scripts/ci/smoke/smoke.py` against them;
   - download one CLI archive and run `pql verify --release -k release/pql-release.public.json`
     on it.

### Risk
- **Breaking release.** 0.2.0 contains the breaking changes listed in the CHANGELOG:
  - stricter keyset parsing;
  - required replay caches;
  - legacy verification off unless the policy turns it on;
  - inputs over the new limits are rejected.

  Under semver 0.x, `^0.1.0` ranges don't pick up 0.2.0, so nobody upgrades by accident.
- **Publishing can't be undone.** PyPI never allows a version number to be reused, and npm only
  allows unpublishing within 72 hours. Run the dry run on the merge commit first (step 1).
- **No code changes.** This PR changes version strings and docs only. The CBOM tool version
  appears in `pql cbom` output.

### How to revert
Before publishing: `git revert` the merge commit. After publishing: a released version can't be
withdrawn. Fix forward with 0.2.1, deprecate the npm version (`npm deprecate pqlock@0.2.0 "<why>"`)
and yank it on PyPI.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
