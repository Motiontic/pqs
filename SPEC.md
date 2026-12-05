# Loop release-0-2-0: cut v0.2.0

## Goal
`main` now holds #18 to #21 (input limits, misuse resistance and FIPS mode, Wycheproof and
differential fuzzing, the legacy policy gate). The CHANGELOG already says these changes ship as
0.2.0, because some inputs that 0.1.0 accepted are now rejected and the API changed. This loop
prepares that release so that a maintainer can publish it from the merge commit by following
`docs/release.md`.

Nothing is published by this loop. Tags, npm, PyPI and the signed CLI need the maintainer's
credentials (npm 2FA, the PyPI token, the offline release signing key).

## Changes
1. **Versions are 0.2.0:** `packages/ts/package.json` and its lockfile, `packages/py/pyproject.toml`,
   the `VERSION` default in `scripts/ci/release.sh`, and the CBOM tool version
   (`cli/cbom/cbom.go`).
2. **CHANGELOG:** `[Unreleased]` becomes `[0.2.0] - 2026-12-05`, with its two `Security` sections
   joined into one, and a new empty `[Unreleased]` above it. The version link is added.
3. **Docs say 0.2.0** where they name the current release: the Go install lines (`@v0.2.0`), the
   README status line, the docs index, `docs/release.md` and the release-verification examples.
   Sample payload strings such as `"release v0.1.0"` in examples and tests are data, not the
   version, and stay.

## Acceptance
- `make ci` and `make release-dry-run` pass (the dry run checks that TS and Python both say 0.2.0,
  packs, installs and smoke-tests both packages, and resolves the Go tag locally).
- `grep` finds no remaining `0.1.0` that names the current release (CHANGELOG history and sample
  payloads excepted).
- Witness: 8/8 use cases pass on the release branch.
- The PR body gives the exact publish commands, in order, for the merge commit.

## Not in scope
Publishing, tagging, signing. Trusted publishing from CI (a separate follow-up).
