#!/usr/bin/env bash
# make build: compile every Go use-case command usecases/<uc>/cmd/<name> to usecases/<uc>/bin/<name>
# (the paths the Witness config starts). Discovered, so new commands need no Makefile change.
source "$(dirname "$0")/common.sh"
if ! have go; then skip "build: go not installed (Go use-case binaries not built)"; exit 0; fi
for m in $(go_modules | grep '^usecases/' || true); do
  for c in "$m"/cmd/*/; do
    [ -d "$c" ] || continue
    name=$(basename "$c")
    step "go build $m/bin/$name"
    (cd "$m" && CGO_ENABLED=0 go build -trimpath -o "bin/$name" "./cmd/$name")
  done
done
echo "build ok"
