#!/usr/bin/env bash
# make toolchain: make sure the pinned runtimes are on PATH, downloading them only when the machine's
# own are too old. PQL needs Node >= 26 (ML-KEM / ML-DSA in node:crypto), Go >= 1.27 (crypto/mlkem,
# crypto/mldsa) and Python >= 3.12. The Witness sandbox ships Node 22, Go 1.23 and Python 3.12, so
# there this script fetches them; on a dev machine that already has them it does nothing.
#
# It also installs dependencies: tracked requirements*.txt (packages/py, usecases/*) into a venv,
# and `npm ci` wherever a package-lock.json is tracked.
#
# Everything goes into .toolchain/ (git-ignored): .toolchain/bin is put first on PATH by
# scripts/ci/common.sh and scripts/run.sh. Downloads are checked against the publisher's checksums.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT=$(pwd)

NODE_VERSION=26.14.0   # https://nodejs.org/dist/index.json
GO_VERSION=1.27.4      # https://go.dev/dl/?mode=json
PY_VERSION=3.13        # via uv when the machine's python3 is older

TC="$ROOT/.toolchain"
mkdir -p "$TC/bin"
have() { command -v "$1" >/dev/null 2>&1; }
# Real binaries, ignoring our own .toolchain/bin.
real() { PATH=$(echo "$PATH" | tr ':' '\n' | grep -vx "$TC/bin" | paste -sd: -) command -v "$1" 2>/dev/null || true; }
major_minor() { sed -E 's/^[^0-9]*([0-9]+)\.([0-9]+).*/\1 \2/'; }
at_least() { # have_major have_minor want_major want_minor
  [ "$1" -gt "$3" ] || { [ "$1" -eq "$3" ] && [ "$2" -ge "$4" ]; }
}

os=$(uname -s | tr 'A-Z' 'a-z')
case "$(uname -m)" in x86_64|amd64) arch=amd64; narch=x64 ;; arm64|aarch64) arch=arm64; narch=arm64 ;;
  *) echo "toolchain: unsupported arch $(uname -m)"; exit 1 ;; esac
sha256() { if have sha256sum; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
sha256_stdin() { if have sha256sum; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1; }

# --- Node -------------------------------------------------------------------------------------
node_ok() { local n; n=$(real node); [ -n "$n" ] && read -r a b < <("$n" --version | major_minor) && at_least "$a" "$b" 26 0; }
if node_ok; then
  rm -f "$TC/bin/node" "$TC/bin/npm" "$TC/bin/npx"
  echo "toolchain: node $($(real node) --version) (system)"
elif [ -x "$TC/node-v$NODE_VERSION/bin/node" ]; then
  echo "toolchain: node v$NODE_VERSION (cached)"
else
  nos=$os; [ "$os" = darwin ] || nos=linux
  name="node-v$NODE_VERSION-$nos-$narch"
  base="https://nodejs.org/dist/v$NODE_VERSION"
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/$name.tar.gz" "$base/$name.tar.gz"
  curl -fsSL --retry 3 -o "$tmp/SHASUMS256.txt" "$base/SHASUMS256.txt"
  want=$(awk -v f="$name.tar.gz" '$2==f{print $1}' "$tmp/SHASUMS256.txt")
  got=$(sha256 "$tmp/$name.tar.gz")
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "toolchain: node checksum mismatch ($got != $want)"; exit 1; }
  tar -xzf "$tmp/$name.tar.gz" -C "$TC"
  mv "$TC/$name" "$TC/node-v$NODE_VERSION"
  rm -rf "$tmp"
  echo "toolchain: node v$NODE_VERSION (downloaded, sha256 ok)"
fi
if ! node_ok; then
  for b in node npm npx; do ln -sf "../node-v$NODE_VERSION/bin/$b" "$TC/bin/$b"; done
fi

# --- Go ---------------------------------------------------------------------------------------
# The go command fetches the pinned toolchain itself (GOTOOLCHAIN), checked against sum.golang.org.
g=$(real go)
if [ -z "$g" ]; then
  echo "toolchain: go not installed (Go steps are skipped)"
  rm -f "$TC/bin/go" "$TC/bin/gofmt"
else
  read -r a b < <(GOTOOLCHAIN=local "$g" env GOVERSION | major_minor)
  if at_least "$a" "$b" 1 27; then
    rm -f "$TC/bin/go" "$TC/bin/gofmt"
    echo "toolchain: $(GOTOOLCHAIN=local "$g" env GOVERSION) (system)"
  else
    printf '#!/bin/sh\nGOTOOLCHAIN=go%s exec %s "$@"\n' "$GO_VERSION" "$g" > "$TC/bin/go"
    chmod 755 "$TC/bin/go"
    "$TC/bin/go" version >/dev/null   # downloads once into the module cache
    goroot=$("$TC/bin/go" env GOROOT)
    ln -sf "$goroot/bin/gofmt" "$TC/bin/gofmt"
    echo "toolchain: $("$TC/bin/go" env GOVERSION) (GOTOOLCHAIN, sum.golang.org verified)"
  fi
fi

# --- Python ---------------------------------------------------------------------------------
# A base interpreter >= 3.12 (the machine's, else uv's), then a venv in .toolchain/venv holding
# every tracked requirements.txt (packages/py, usecases/*). .toolchain/bin/python3 is the venv's.
p=$(real python3)
py_ok() { [ -n "$p" ] && read -r a b < <("$p" --version 2>&1 | major_minor) && at_least "$a" "$b" 3 12; }
if py_ok; then
  base=$p
elif have uv; then
  uv python install "$PY_VERSION" >/dev/null
  base=$(uv python find "$PY_VERSION")
else
  base=
  echo "toolchain: python3 >= 3.12 not found and no uv to install it (Python steps are skipped)"
fi
if [ -n "$base" ]; then
  reqs=$(git ls-files -co --exclude-standard -- 'packages/py/requirements*.txt' 'usecases/*/requirements*.txt' 2>/dev/null || true)
  if [ ! -x "$TC/venv/bin/python3" ]; then
    "$base" -m venv "$TC/venv"
    "$TC/venv/bin/python3" -m pip install --quiet --disable-pip-version-check --upgrade pip
  fi
  stamp=$(cat $reqs /dev/null | sha256_stdin)
  if [ -n "$reqs" ] && [ "$(cat "$TC/venv/.reqs" 2>/dev/null)" != "$stamp" ]; then
    for r in $reqs; do "$TC/venv/bin/python3" -m pip install --quiet --disable-pip-version-check -r "$r"; done
    echo "$stamp" > "$TC/venv/.reqs"
  fi
  # A wrapper, not a symlink: Python finds its venv from the path it was started by.
  rm -f "$TC/bin/python3" "$TC/bin/python"
  printf '#!/bin/sh\nexec "%s" "$@"\n' "$TC/venv/bin/python3" > "$TC/bin/python3"
  chmod 755 "$TC/bin/python3"
  ln -sf python3 "$TC/bin/python"
  echo "toolchain: $("$TC/bin/python3" --version) venv ($(echo $reqs | wc -w | tr -d ' ') requirements file(s))"
fi

# --- Node packages ----------------------------------------------------------------------------
# npm ci in every folder with a tracked package-lock.json (none of the SDK core needs one).
for lock in $(git ls-files -- 'package-lock.json' '*/package-lock.json' 2>/dev/null || true); do
  d=$(dirname "$lock")
  if [ ! -d "$d/node_modules" ] || [ "$lock" -nt "$d/node_modules" ]; then
    (cd "$d" && PATH="$TC/bin:$PATH" npm ci --no-audit --no-fund --loglevel=error)
    touch "$d/node_modules"
    echo "toolchain: npm ci in $d"
  fi
done

# --- Real servers for the use cases (uc2 Postgres, uc3 MinIO) ----------------------------------
# Pinned and verified; cached under .toolchain/infra. PQL_SKIP_INFRA=1 skips. See scripts/infra.py.
PATH="$TC/bin:$PATH" "$TC/bin/python3" -I scripts/infra.py
