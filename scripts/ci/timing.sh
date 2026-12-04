#!/usr/bin/env bash
# make timing: dudect-style timing tests on PQL's own compare and parse paths in each SDK, and the
# vendored NIST ACVP vectors (ML-KEM, ML-DSA) through each engine (timing/, L11).
source "$(dirname "$0")/common.sh"

step "acvp + timing ts: node --test"
node --test timing/acvp/acvp.test.mjs timing/ts/timing.test.mjs

if have python3; then
  step "acvp py: unittest"
  python3 -m unittest discover -s timing/acvp -p 'test_*.py'
  step "timing py: unittest"
  PYTHONPATH=packages/py python3 -m unittest discover -s timing/py -p 'test_*.py'
else
  skip "acvp/timing py: python3 not installed"
fi

if have go; then
  step "acvp + timing go: go test"
  (cd timing/go && go test -count=1 -v . | grep -E '^(=== RUN|--- |ok|FAIL|PASS)|timing ')
else
  skip "acvp/timing go: go not installed"
fi
echo "timing ok"
