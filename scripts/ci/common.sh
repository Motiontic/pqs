# Shared helpers for scripts/ci/*.sh. Sourced, not executed.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
ROOT=$(pwd)
export PATH="$ROOT/.toolchain/bin:$PATH"   # pinned runtimes, see scripts/toolchain.sh
have() { command -v "$1" >/dev/null 2>&1; }
skip() { echo "SKIP $*"; }
step() { echo "==> $*"; }
# Tracked + untracked-but-not-ignored files, so local junk (worktrees/, .venv/) never gets linted.
files() {
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git ls-files -co --exclude-standard -- "$@"
  else
    local args=() p
    for p in "$@"; do args+=(-o -name "${p##*/}"); done
    find . \( -path ./node_modules -o -path ./worktrees -o -path ./.git -o -name .venv \) -prune \
      -o -type f \( -false "${args[@]}" \) -print | sed 's|^\./||'
  fi | while IFS= read -r f; do [ -f "$f" ] && echo "$f"; done
}
go_modules() { files 'go.mod' '*/go.mod' | xargs -n1 dirname | sort -u; }
