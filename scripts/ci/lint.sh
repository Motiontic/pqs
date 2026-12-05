#!/usr/bin/env bash
# make lint: syntax and format checks for every language present. Missing toolchains are skipped.
source "$(dirname "$0")/common.sh"

step "json: every *.json parses"
files '*.json' | node -e '
  const fs = require("fs"); let bad = 0;
  for (const f of fs.readFileSync(0, "utf8").split("\n").filter(Boolean)) {
    try { JSON.parse(fs.readFileSync(f, "utf8")); } catch (e) { console.error("  " + f + ": " + e.message); bad++; }
  }
  process.exit(bad ? 1 : 0);'

step "js/ts: node --check"
for f in $(files '*.js' '*.mjs' '*.ts'); do node --check "$f"; done

step "ts: tsc type check (packages/ts, sources and tests)"
if [ -x packages/ts/node_modules/.bin/tsc ]; then
  (cd packages/ts && node_modules/.bin/tsc -p tsconfig.check.json)
else
  echo "packages/ts/node_modules missing: run scripts/toolchain.sh (npm ci)"; exit 1
fi

step "shell: bash -n"
for f in $(files '*.sh'); do bash -n "$f"; done

if have python3; then
  step "python: py_compile"
  for f in $(files '*.py'); do python3 -m py_compile "$f"; done
  if have ruff; then step "python: ruff"; ruff check --quiet $(files '*.py'); else skip "ruff: not installed"; fi
else
  skip "python: python3 not installed"
fi

if have go; then
  for m in $(go_modules); do
    step "go: gofmt + vet in $m"
    out=$(gofmt -l "$m"); [ -z "$out" ] || { echo "gofmt needed:"; echo "$out"; exit 1; }
    (cd "$m" && go vet ./...)
  done
else
  skip "go: not installed"
fi
echo "lint ok"
