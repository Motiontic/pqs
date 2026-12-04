#!/usr/bin/env bash
# make fuzz: time-boxed fuzzing of the envelope, keyset, token and signature parsers (L11).
# Go native fuzzing (fuzz/go, one target at a time) plus the TS and Python mutation fuzzers
# (fuzz/ts, fuzz/py), all seeded from fuzz/corpus and spec/vectors. Any crash fails the build.
#   PQL_FUZZTIME     per Go target (default 30s)
#   PQL_FUZZ_SECONDS per TS / Python target (default 6)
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
  step "fuzz go: seeds as unit tests"
  (cd fuzz/go && go test -count=1 .)
  for t in FuzzOpen FuzzOpenText FuzzVerify FuzzTokenCheck FuzzKeysetLoad; do
    step "fuzz go: $t ($GO_TIME)"
    (cd fuzz/go && go test -run '^$' -fuzz "^$t\$" -fuzztime "$GO_TIME" .)
  done
else
  skip "fuzz go: go not installed"
fi
echo "fuzz ok: 0 crashes"
