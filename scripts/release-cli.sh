#!/usr/bin/env bash
# Build the pql CLI release archives: one per platform, plus SHA256SUMS and a detached PQL release
# signature (.pqlsig) for every archive and for SHA256SUMS. Attach everything in OUT to the GitHub
# release.
#
#   PQL_RELEASE_KEY=~/.config/pql/release-signing.keyset.json scripts/release-cli.sh 0.1.0 [OUT]
#
# PQL_RELEASE_KEY is the PRIVATE release signing keyset. It lives outside the repo and is never
# committed. Its public half is release/pql-release.public.json, which users verify against:
#   pql verify --release -k release/pql-release.public.json pql_0.1.0_linux_amd64.tar.gz
# Without PQL_RELEASE_KEY the archives and SHA256SUMS are still built, but nothing is signed (for
# a local dry run).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
export PATH="$ROOT/.toolchain/bin:$PATH"

VERSION=${1:?usage: scripts/release-cli.sh VERSION [OUT]}
OUT=${2:-$ROOT/dist/cli-$VERSION}
case "$VERSION" in v*) echo "VERSION without the v prefix, e.g. 0.1.0"; exit 2 ;; esac
TARGETS="darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64"

# A signature is permanent: only sign a clean tree that is exactly the release tag.
if [ -n "${PQL_RELEASE_KEY:-}" ]; then
  [ -z "$(git status --porcelain)" ] || { echo "release-cli: the working tree is not clean; refusing to sign"; exit 1; }
  tag_commit=$(git rev-parse -q --verify "refs/tags/v$VERSION^{commit}") || { echo "release-cli: tag v$VERSION does not exist"; exit 1; }
  [ "$(git rev-parse HEAD)" = "$tag_commit" ] || { echo "release-cli: HEAD is not tag v$VERSION; refusing to sign"; exit 1; }
fi

# OUT is wiped first, so it must be a new directory or one this script made (it holds pql_* files).
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT")" ] && ! ls "$OUT" | grep -q '^pql_'; then
  echo "release-cli: $OUT exists and is not a previous CLI release output; refusing to delete it"; exit 1
fi
rm -rf "$OUT"
mkdir -p "$OUT"
STAGE=$(mktemp -d)
ok=0
# On any failure, nothing half-built or half-signed is left behind.
trap 'rm -rf "$STAGE"; [ "$ok" = 1 ] || rm -rf "$OUT"' EXIT

# A host binary first: it signs the archives below.
(cd cli && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$STAGE/pql-host" .)

for t in $TARGETS; do
  os=${t%/*} arch=${t#*/}
  name="pql_${VERSION}_${os}_${arch}"
  dir="$STAGE/$name"
  mkdir -p "$dir"
  exe=pql
  [ "$os" = windows ] && exe=pql.exe
  (cd cli && CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$dir/$exe" .)
  cp LICENSE NOTICE "$dir/"
  if [ "$os" = windows ]; then
    (cd "$STAGE" && zip -qr -X "$OUT/$name.zip" "$name")
  else
    # Fixed owner, and no macOS extended attributes (GNU tar warns on their pax headers).
    if tar --version 2>/dev/null | grep -q bsdtar; then
      COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata --uid 0 --gid 0 --uname root --gname root \
        -czf "$OUT/$name.tar.gz" -C "$STAGE" "$name"
    else
      tar --owner=0 --group=0 --numeric-owner --sort=name -czf "$OUT/$name.tar.gz" -C "$STAGE" "$name"
    fi
  fi
  echo "built $name"
done

(cd "$OUT" && shasum -a 256 pql_* > SHA256SUMS)
cat "$OUT/SHA256SUMS"

if [ -n "${PQL_RELEASE_KEY:-}" ]; then
  for f in "$OUT"/pql_* "$OUT/SHA256SUMS"; do
    "$STAGE/pql-host" sign --release -k "$PQL_RELEASE_KEY" "$f" -o "$f.pqlsig"
    "$STAGE/pql-host" verify --release -k "$ROOT/release/pql-release.public.json" "$f" --sig "$f.pqlsig" >/dev/null
  done
  echo "signed and verified $(ls "$OUT"/*.pqlsig | wc -l | tr -d ' ') files against release/pql-release.public.json"
else
  echo "PQL_RELEASE_KEY not set: archives are NOT signed (dry run)"
fi
ok=1
ls -l "$OUT"
