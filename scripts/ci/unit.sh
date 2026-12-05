#!/usr/bin/env bash
# make unit: harness tests and each SDK's unit tests. Missing toolchains are skipped.
source "$(dirname "$0")/common.sh"

step "harness: node --test"
node --test usecases/harness/test/

step "ts sdk: node --test"
node --test 'packages/ts/**/*.test.ts'

if have python3; then
  step "py sdk: unittest"
  PYTHONPATH=packages/py python3 -m unittest discover -s packages/py -t packages/py -p 'test_*.py'
else
  skip "py sdk: python3 not installed"
fi

if have go; then
  step "go sdk: go test"
  (cd packages/go && go test ./...)
  step "go sdk: go test in FIPS 140-3 mode (GODEBUG=fips140=on)"
  (cd packages/go && GODEBUG=fips140=on go test ./...)
  step "uc2 service: go test"
  (cd usecases/uc2-db-fields && go test ./...)
else
  skip "go sdk: go not installed"
fi
echo "unit ok"
