# Loop pql-rename: rename PQS to PQL (Post Quantum Lock)

## Goal
The product is now **PQL, Post Quantum Lock**. Rename every PQS identifier in code, spec, docs,
vectors and use cases in one PR. Nothing is published yet, so wire-format identifiers may change.

## Acceptance
- [ ] Suites renamed: PQL-DEFAULT, PQL-HIGH, PQL-CNSA and PQL-LEGACY (the numeric suite ids are unchanged).
- [ ] Wire format renamed: envelope magic `PQL1`, signature magic `PQLG`, data-key record `PQLK`,
      text prefixes `pql1.`, `pqlg.` and `pqlr.`, keyset format `pql_keyset`. The release
      signature extension is `.pqlsig`.
- [ ] `spec/vectors` regenerated with `generate.mjs --write` and `generate-suites.mjs --write`.
      The JS reference checker passes (148/148), and so does the Go checker.
- [ ] CLI renamed to `pql`. Error types renamed (`PQLError`, `PQLOpenError`, `PQLVerifyError`, ...).
      Use-case binaries renamed (`cmd/pql`, `cmd/pql-scan`).
- [ ] Package names: npm `pqlock`, PyPI `pqlock` (import `pqlock`, folder `packages/py/pqlock`).
      The Go module stays `github.com/Motiontic/pqs/packages/go`, because a Go module path must
      match the repo URL. The product name stays PQL.
- [ ] Witness wiring variables renamed to `PQL_*`, and the config moved to `witness/pql.config.json`.
- [ ] "Post Quantum Lock" wording throughout. README Status describes the shipped v0.1.0 state.
- [ ] `make ci` passes, and all 8 use cases pass on the PR's Witness deployment.

## Out of scope (ask the user first)
- Renaming the GitHub repo `Motiontic/pqs` and the Witness project key `PQS`. The config's
  `repo` field and repo URLs keep `Motiontic/pqs` until then.
- Historical loop slugs (`pqs-l00-foundation`, ...), the `feat/pqs-*` branch names, and the
  `loops.json` and `CLAUDE.md` workspace files.
- Publishing to npm or PyPI.

## Rules
- No cryptographic math. This loop only renames identifiers.
- `spec/` is a sensitive path, so the diff summary goes to the user before pushing.
