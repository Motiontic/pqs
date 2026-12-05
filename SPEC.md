# Loop release-v010: make v0.1.0 releasable to the public

## Goal
Everything the public release needs on `main`, so the release itself is mechanical: tag, publish
npm and PyPI from this Mac, attach the CLI binaries, flip the repo public. The user decided:
`Motiontic/pqs` goes public as it is, and packages are published from this Mac with the user's own
npm login and PyPI token.

## Found while preparing (blockers)
- **The npm package does not import.** It ships raw `.ts`, and Node refuses to strip types under
  `node_modules` (`ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`, checked on Node 26.10). The
  release dry run only listed the tarball, so it never caught this.
- **The TypeScript was never type-checked.** `tsc` reports 2 errors (`crypto.JsonWebKey` in
  `legacy`).
- **The CLI has no install path.** `cli/go.mod` uses a `replace`, so `go install …@v0.1.0` cannot
  work, and nothing documents how to get `pql`.

## Acceptance
1. **npm package works when installed.**
   - `packages/ts` compiles with `tsc` to `dist/` (`.js` plus `.d.ts`; `rewriteRelativeImportExtensions`).
   - `exports` points `types` and `default` at `dist`. `prepack` builds. `"private": true` is removed.
   - `typescript` and `@types/node` are pinned devDependencies with a lockfile.
   - The repo itself keeps running the `.ts` sources directly.
2. **Type checking runs in `make ci`.** `tsc --noEmit` is part of lint, and the 2 errors are fixed.
3. **The release dry run installs what it builds.**
   - npm: `npm pack`, install the tarball into an empty project, and run a seal/open, sign/verify and
     tokens round trip.
   - Python: build the wheel, install it into a fresh venv, and run the same round trip.
4. **CLI binaries.**
   - `scripts/release-cli.sh` builds `pql` for darwin/linux × amd64/arm64 and windows/amd64
     (CGO off, `-trimpath`, version stamped). It writes `SHA256SUMS` and signs each archive with
     `pql sign --release` using the release signing keyset.
   - `pql version` prints the version.
   - The public release keyset is committed at `release/pql-release.public.json`. The private one
     never enters the repo.
5. **Package metadata.**
   - npm: `repository` (with `directory`), `homepage`, `bugs`, `keywords`, README.
   - PyPI: `[project.urls]`, `readme`, `keywords`, `classifiers` (Alpha, Security :: Cryptography), `authors`.
   - Each package has its own README with the unaudited-preview notice, install, a short example and links.
6. **Public-facing repo files.**
   - The README is rewritten for a newcomer: what it is, install for the 3 SDKs and the CLI, a
     30-second example, suites, docs, status.
   - The development process (waves, loops, Witness) moves to `CONTRIBUTING.md`.
   - `CHANGELOG.md` covers 0.1.0.
   - GitHub CI runs `make ci` on PRs and pushes to main. Timing and fuzz run in a separate,
     non-blocking job, because shared runners are noisy.
   - Actions are pinned by SHA. Dependabot covers actions, npm, pip and gomod. There is an issue
     template config that sends security reports to SECURITY.md.
   - Private Intraface PRD links are removed.
7. **`docs/release.md`** describes the real sequence used for v0.1.0, and the Go quickstart
   explains the `pqs` import path and how to get the CLI.

## Done
- `make ci` and `make release-dry-run` pass, including both install smoke tests.
- A fresh-context review is converged.
- The PR passes in Witness with 8/8 use cases, and is merged.
- The release steps (tags, GitHub release, npm, PyPI, repo public plus security settings) follow
  `docs/release.md`.
