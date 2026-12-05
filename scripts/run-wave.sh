#!/usr/bin/env bash
# Run one wave of PQL loops with gloop (gstack-loops).
# Usage: scripts/run-wave.sh <wave-number>   (0..4, see loops/waves.json)
# Loops in a wave run in parallel, at most maxParallel at once.
# Builds and tests happen in Witness (the PR triggers a sandbox); this script only drives the agents.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
WAVE="${1:?usage: run-wave.sh <wave>}"
MAX=$(jq -r .maxParallel loops/waves.json)
FIX=$(jq -r .fixCycles loops/waves.json)
SLUGS=$(jq -r --arg w "$WAVE" '.waves[$w][]' loops/waves.json)
# Loop names in waves.json are L00-foundation etc.; branch slugs are lowercase (feat/pqs-l00-foundation).
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# Gate: every loop in earlier waves must have a merged PR.
for w in $(jq -r --arg w "$WAVE" '.waves | keys[] | select(tonumber < ($w|tonumber))' loops/waves.json); do
  for s in $(jq -r --arg w "$w" '.waves[$w][]' loops/waves.json); do
    n=$(gh pr list --state merged --head "feat/pqs-$(lower "$s")" --json number -q 'length')
    [ "$n" -gt 0 ] || { echo "blocked: $s (wave $w) has no merged PR yet"; exit 2; }
  done
done

run_loop() {
  local s="$1" slug; slug="pqs-$(lower "$1")"
  gloop new "$slug" --repos pqs >/dev/null
  local wt; wt=$(git worktree list --porcelain | awk -v b="refs/heads/feat/$slug" '/^worktree /{p=$2} $0=="branch "b{print p}')
  cp "loops/$s.md" "$wt/SPEC.md"
  gloop run "$slug" --mode autonomous --no-servers --fix-cycles "$FIX" \
    > ".loops-wave-$WAVE-$s.log" 2>&1 && echo "PASS  $s" || echo "BLOCKED  $s (see .loops-wave-$WAVE-$s.log)"
}

running=0
for s in $SLUGS; do
  run_loop "$s" &
  running=$((running+1))
  if [ "$running" -ge "$MAX" ]; then wait -n; running=$((running-1)); fi
done
wait
echo "wave $WAVE done. Each PASS has a ready-for-review PR; Witness verdicts are on each deployment."
