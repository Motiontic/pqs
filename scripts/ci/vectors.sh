#!/usr/bin/env bash
# make vectors: re-verify spec/vectors with the node:crypto reference and, if Go is present,
# the independent Go-stdlib seal checker.
source "$(dirname "$0")/common.sh"
step "vectors: node reference"
node spec/vectors/ref/check.mjs
if have go; then
  step "vectors: go stdlib (seal half)"
  (cd spec/vectors/check-go && go run . ..)
else
  skip "vectors (go): go not installed"
fi
# Wycheproof: the vendored files must match the pinned upstream hashes. The per-SDK runners
# (packages/*/…wycheproof…) run with each SDK's unit tests and re-check the hashes themselves.
step "vectors: wycheproof manifest"
bash vectors/wycheproof/fetch.sh --check
