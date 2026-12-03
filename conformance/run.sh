#!/usr/bin/env bash
# make conformance: run each SDK's vector runner against spec/vectors.
#
# L00 skeleton. An SDK is "pending" until its loop (L01 ts, L02 py, L03 go) adds the runner file
# below; L04 adds the cross-language matrix here. Missing toolchains are skipped.
# PQS_CONFORMANCE_STRICT=1 turns "pending" and "skipped" into failures (L04 sets this).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$(pwd)/.toolchain/bin:$PATH"
have() { command -v "$1" >/dev/null 2>&1; }
STRICT=${PQS_CONFORMANCE_STRICT:-0}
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

echo "conformance: $fail failed, $pending pending/skipped (strict=$STRICT)"
[ "$fail" -eq 0 ] || exit 1
[ "$STRICT" = 1 ] && [ "$pending" -gt 0 ] && exit 1
exit 0
