#!/usr/bin/env bash
# make fuzz: time-boxed fuzzing of every parser and opener that takes untrusted bytes (L11,
# harden-testing): envelopes, signatures, tokens, keysets, webhooks, legacy JWKS/JWT, audit calls and
# log lines, policy, seal_batch fields, rotate records, streams and the base64url decoder.
# Go native fuzzing (fuzz/go, one target at a time) plus the TS and Python mutation fuzzers
# (fuzz/ts, fuzz/py), all seeded from fuzz/corpus, spec/vectors and inputs generated in memory.
# Any crash fails the build. Fuzz/go's `go test .` step also runs the deterministic "just over the
# limit" checks (fuzz/go/limits_test.go).
#   PQL_FUZZTIME     per Go target (default 30s; 15 targets)
#   PQL_FUZZ_SECONDS per TS / Python target (default 6; 15 targets each)
# Default total: about 15 x 30s + 2 x 15 x 6s = 10.5 minutes, plus build time.
# TS/Python crashers go to $PQL_FUZZ_CRASH_DIR (default $TMPDIR/pql-fuzz-crashers); Go writes its own
# under fuzz/go/testdata/fuzz/ (commit one there to keep it as a regression seed).
source "$(dirname "$0")/common.sh"
GO_TIME=${PQL_FUZZTIME:-30s}
export PQL_FUZZ_SECONDS=${PQL_FUZZ_SECONDS:-6}

step "fuzz ts: node fuzz/ts/fuzz.mjs"
node fuzz/ts/fuzz.mjs

if have python3; then
  step "fuzz py: fuzz/py/fuzz.py"
  PYTHONPATH=packages/py python3 fuzz/py/fuzz.py
else
  skip "fuzz py: python3 not installed"
fi

if have go; then
  step "fuzz go: seeds and limit checks as unit tests"
  (cd fuzz/go && go test -count=1 .)
  # Every Fuzz* function in the fuzz file (the same list .clusterfuzzlite/build.sh builds).
  targets=$(sed -nE 's/^func (Fuzz[A-Za-z0-9_]+)\(f \*testing\.F\).*/\1/p' fuzz/go/fuzz_test.go)
  [ -n "$targets" ] || { echo "no Go fuzz targets found"; exit 1; }
  for t in $targets; do
    step "fuzz go: $t ($GO_TIME)"
    (cd fuzz/go && go test -run '^$' -fuzz "^$t\$" -fuzztime "$GO_TIME" .)
  done
else
  skip "fuzz go: go not installed"
fi
echo "fuzz ok: 0 crashes"
