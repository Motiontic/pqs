#!/usr/bin/env bash
# Run a command with the pinned toolchains (.toolchain/bin, see scripts/toolchain.sh) first on PATH.
# The Witness services start through this: `scripts/run.sh node usecases/harness/server.js`.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export PATH="$ROOT/.toolchain/bin:$PATH"
exec "$@"
