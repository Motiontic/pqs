#!/usr/bin/env bash
# make release-dry-run: everything a v0.1.0 release would do, without publishing and without
# credentials (L11). Not part of `make ci`. Writes nothing to a registry; the Go tag is created
# locally to prove it resolves, listed with `git tag -n`, then deleted (unless PQS_KEEP_TAG=1),
# because a tag belongs on the merge commit on main, never on a feature branch, and is never pushed.
#   1. versions agree: packages/ts/package.json, packages/py/pyproject.toml, $VERSION
#   2. npm: npm pack --dry-run in packages/ts (tarball contents, no tests, no keys)
#   3. PyPI: sdist + wheel of packages/py into a temp dir (python -m build), contents listed
#   4. Go: go mod verify + go list for packages/go, local annotated tag packages/go/v$VERSION
source "$(dirname "$0")/common.sh"
VERSION=${VERSION:-0.1.0}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

step "release: versions"
ts=$(node -p 'require("./packages/ts/package.json").version')
py=$(sed -n 's/^version = "\(.*\)"/\1/p' packages/py/pyproject.toml)
echo "ts=$ts py=$py want=$VERSION"
[ "$ts" = "$VERSION" ] && [ "$py" = "$VERSION" ] || { echo "version mismatch"; exit 1; }

step "release: npm pack --dry-run (packages/ts)"
(cd packages/ts && npm_config_cache="$TMP/npm-cache" npm pack --dry-run 2>&1) | tee "$TMP/npm.txt"
if grep -E '\.test\.ts|\.key$|\.pem$|\.env' "$TMP/npm.txt"; then echo "npm tarball would ship tests or secrets"; exit 1; fi

step "release: python sdist + wheel (packages/py)"
python3 -m venv "$TMP/venv"
"$TMP/venv/bin/python" -m pip install --quiet --disable-pip-version-check build
"$TMP/venv/bin/python" -m build --sdist --wheel --outdir "$TMP/dist" packages/py
ls -l "$TMP/dist"
"$TMP/venv/bin/python" - "$TMP/dist" <<'PY'
import sys, tarfile, zipfile, pathlib
d = pathlib.Path(sys.argv[1])
for f in sorted(d.iterdir()):
    names = zipfile.ZipFile(f).namelist() if f.suffix == ".whl" else tarfile.open(f).getnames()
    bad = [n for n in names if n.endswith((".key", ".pem", ".env")) or "/.env" in n]
    print(f"{f.name}: {len(names)} files")
    for n in names:
        print("   ", n)
    if bad:
        sys.exit(f"{f.name} would ship: {bad}")
PY
rm -rf packages/py/build packages/py/*.egg-info

step "release: go module + local tag"
(cd packages/go && go mod verify && go list -m && go list ./... | head -20)
tag="packages/go/v$VERSION"
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then echo "tag $tag already exists"; exit 1; fi
git tag -a "$tag" -m "pqs Go SDK v$VERSION (dry run, never pushed)"
git tag -n -l "$tag"
git show --no-patch --format='tag target: %H %s' "$tag^{commit}"
if [ "${PQS_KEEP_TAG:-0}" != 1 ]; then git tag -d "$tag"; fi
echo "release dry-run ok: nothing published, nothing pushed"
