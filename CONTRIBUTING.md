# Contributing to PQL

Thanks for helping. PQL is security software, so a few rules matter more than usual.

## Ground rules

- **Never implement cryptographic primitives.** PQL composes primitives from validated engines
  only: `node:crypto` (OpenSSL ≥ 3.5), pyca/cryptography, and the Go standard library. A PR that
  adds primitive math (field arithmetic, a KEM, a hash) will be declined.
- **The three SDKs must stay byte-compatible.** A change to the wire format starts in
  [spec/](spec/README.md), with new vectors, and lands in TypeScript, Python and Go together.
- **Security problems go to [SECURITY.md](SECURITY.md)**, never to a public issue or PR.
- Keep changes small and focused. Explain *why* in the PR description.

## Layout

    spec/            v0 wire format (envelope, suites, keyset, tokens), vectors, reference checker
    packages/ts      Node.js SDK, published to npm as pqlock (compiled to dist/ on pack)
    packages/py      Python SDK, published to PyPI as pqlock
    packages/go      Go SDK, module github.com/Motiontic/pqs/packages/go
    cli/             the pql CLI (keys, seal, open, sign, verify, scan, cbom, release signing)
    conformance/     per-SDK vector runs and the cross-language matrix
    fuzz/, timing/   parser fuzzing and statistical timing tests
    usecases/        harness + 8 end-to-end use cases (uc1..uc8), each with scenario.json
    docs/            quickstarts, migration guide, threat model, release process

Modules have the same name in every language: seal, sign, keyset, policy, tokens, tls, audit,
legacy, stream, rotate, webhooks, seal_batch (`packages/ts/<module>/`,
`packages/py/pqlock/<module>/`, `packages/go/<module>/`).

## Build and test

    make ci                # toolchain, lint (incl. tsc), unit, vectors, conformance, timing, fuzz, build
    make vectors           # re-check spec/vectors
    make release-dry-run   # pack npm + PyPI, install both into empty projects, smoke-test, Go tag dry run

`scripts/toolchain.sh` (the first step of `make ci`) fetches pinned runtimes into `.toolchain/`
when your own are too old. Node 26.14.0 is checked against nodejs.org's SHASUMS256, and Go 1.27.4
comes through GOTOOLCHAIN and is checked against sum.golang.org. It also installs the Python and
npm dependencies, so a fresh clone needs only `make ci`. The timing tests are statistical and can
fail on a heavily loaded machine; rerun before you investigate.

## How the project is developed

PQL was built in 12 "loops" (`loops/`, one spec per loop) in 5 waves (`loops/waves.json`), each
loop one PR, using [gstack-loops](https://github.com/csakash/gstack-loops). Every PR is deployed to
a [Witness](https://witness.motiontic.com) sandbox, where all 8 use cases run against real services
(`witness/pql.config.json`) before merge. GitHub Actions runs `make ci` on every PR as well.
`scripts/run-wave.sh` replays a wave.

## Releases

See [docs/release.md](docs/release.md). Versions follow SemVer. Before 1.0, a minor version may
change the API or the wire format. Any change is noted in [CHANGELOG.md](CHANGELOG.md).

By contributing you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
