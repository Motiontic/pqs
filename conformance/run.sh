#!/usr/bin/env bash
# make conformance: each SDK's vector runner against spec/vectors, then the cross-language matrix
# (conformance/matrix.mjs: seal/sign in each of ts/py/go, open/verify in each, 9 + 9 pairs), then the
# cross-SDK differential fuzzer (conformance/diff.mjs).
#
# Strict by default (L04): a missing runner or toolchain is a failure, because `make ci` installs
# every toolchain first. PQL_CONFORMANCE_STRICT=0 downgrades "pending"/"skipped" to warnings for a
# partial local run. PQL_CONFORMANCE_REPORT=FILE also writes the matrix result as JSON.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$(pwd)/.toolchain/bin:$PATH"
have() { command -v "$1" >/dev/null 2>&1; }
STRICT=${PQL_CONFORMANCE_STRICT:-1}
fail=0; pending=0

run_lang() { # lang tool runner-file command...
  local lang=$1 tool=$2 file=$3; shift 3
  if ! have "$tool"; then echo "SKIP    $lang: $tool not installed"; pending=$((pending+1)); return; fi
  if [ ! -f "$file" ]; then echo "PENDING $lang: no vector runner yet ($file)"; pending=$((pending+1)); return; fi
  echo "==> $lang: $*"
  if "$@"; then echo "PASS    $lang"; else echo "FAIL    $lang"; fail=$((fail+1)); fi
}

run_lang ts node packages/ts/test/vectors.test.ts node --test packages/ts/test/vectors.test.ts
run_lang py python3 packages/py/tests/test_vectors.py env PYTHONPATH=packages/py python3 -m unittest tests.test_vectors -v
run_lang go go packages/go/vectors_test.go bash -c 'cd packages/go && go test -run Vectors .'

# Cross-language matrix: needs all three runtimes.
if have node && have python3 && have go; then
  echo "==> matrix: node conformance/matrix.mjs"
  if node conformance/matrix.mjs ${PQL_CONFORMANCE_REPORT:+--report "$PQL_CONFORMANCE_REPORT"}; then
    echo "PASS    matrix"
  else
    echo "FAIL    matrix"; fail=$((fail+1))
  fi
  # The matrix runner's own tests (option parsing, cleanup of private keysets on interrupt).
  echo "==> matrix tests: node --test conformance/*.test.mjs"
  if node --test conformance/*.test.mjs; then echo "PASS    matrix tests"; else echo "FAIL    matrix tests"; fail=$((fail+1)); fi
  # Differential fuzzing (conformance/diff.mjs): the same mutated envelopes, signatures, tokens and
  # keysets go to all three SDKs, which must agree exactly. Time box PQL_DIFF_SECONDS (default 10);
  # PQL_DIFF_SEED pins the seed (default: random, printed). Disagreements go to PQL_FUZZ_CRASH_DIR.
  echo "==> diff: node conformance/diff.mjs${PQL_DIFF_SEED:+ --seed $PQL_DIFF_SEED}"
  if node conformance/diff.mjs ${PQL_DIFF_SEED:+--seed "$PQL_DIFF_SEED"}; then
    echo "PASS    diff"
  else
    echo "FAIL    diff"; fail=$((fail+1))
  fi
else
  echo "SKIP    matrix: needs node, python3 and go"; pending=$((pending+1))
  echo "SKIP    diff: needs node, python3 and go"; pending=$((pending+1))
fi

echo "conformance: $fail failed, $pending pending/skipped (strict=$STRICT)"
[ "$fail" -eq 0 ] || exit 1
[ "$STRICT" = 1 ] && [ "$pending" -gt 0 ] && exit 1
exit 0
