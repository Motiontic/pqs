#!/usr/bin/env bash
# Vendored Wycheproof vectors (C2SP/wycheproof testvectors_v1 at the pinned commit).
#   fetch.sh            re-download every file and accept it only if its SHA-256 matches the
#                       committed MANIFEST.json; nothing is replaced on a mismatch.
#   fetch.sh --check    verify the vendored *.json.gz against MANIFEST.json, offline: same commit,
#                       exactly the files listed below, no extra .json.gz, every hash equal.
#   fetch.sh --update   after changing COMMIT or FILES on purpose: download and rewrite
#                       MANIFEST.json from what was downloaded. Review the diff.
set -euo pipefail
cd "$(dirname "$0")"
COMMIT=c0cfeee0654850a5f407628a00381e6e685227cd
FILES=(
  mlkem_768_test mlkem_768_encaps_test mlkem_768_keygen_seed_test mlkem_768_semi_expanded_decaps_test
  mlkem_1024_test mlkem_1024_encaps_test mlkem_1024_keygen_seed_test mlkem_1024_semi_expanded_decaps_test
  mldsa_44_verify_test mldsa_65_verify_test mldsa_87_verify_test
  x25519_test ed25519_test aes_gcm_test ecdh_secp384r1_test
  ecdsa_secp384r1_sha512_p1363_test ecdsa_secp256r1_sha256_p1363_test
  hkdf_sha256_test hkdf_sha384_test
  rsa_signature_2048_sha256_test rsa_signature_3072_sha256_test rsa_signature_4096_sha256_test rsa_signature_8192_sha256_test
)
sha() { if command -v sha256sum >/dev/null; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi; }
mode=${1:-fetch}

if [ "$mode" = "--check" ]; then
  COMMIT=$COMMIT FILES="${FILES[*]}" python3 - <<'PY'
import glob, gzip, hashlib, json, os, sys, zlib
m = json.load(open("MANIFEST.json"))
want = sorted(os.environ["FILES"].split())
problems = []
if m.get("commit") != os.environ["COMMIT"]:
    problems.append("manifest commit %s != fetch.sh COMMIT" % m.get("commit"))
if sorted(m["files"]) != want:
    problems.append("manifest files differ from fetch.sh FILES")
extra = sorted(set(f[: -len(".json.gz")] for f in glob.glob("*.json.gz")) - set(want))
if extra:
    problems.append("unlisted files: " + " ".join(extra))
for f in want:
    try:
        h = hashlib.sha256(gzip.open(f + ".json.gz").read()).hexdigest()
    except (OSError, EOFError, zlib.error) as e:  # missing, truncated or corrupt
        problems.append("%s: %s" % (f, e))
        continue
    if h != m["files"].get(f):
        problems.append("MISMATCH " + f)
print("wycheproof: %d files, commit %s, %s" % (len(want), os.environ["COMMIT"][:12], "; ".join(problems) or "hashes ok"))
sys.exit(1 if problems else 0)
PY
  exit
fi
case "$mode" in fetch|--update) ;; *) echo "usage: fetch.sh [--check|--update]" >&2; exit 2 ;; esac

tmp=$(mktemp -d "${TMPDIR:-/tmp}/wycheproof.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
entries=()
for f in "${FILES[@]}"; do
  curl -fsSL "https://raw.githubusercontent.com/C2SP/wycheproof/$COMMIT/testvectors_v1/$f.json" -o "$tmp/$f.json"
  h=$(sha < "$tmp/$f.json")
  if [ "$mode" = fetch ]; then
    want=$(python3 -c 'import json,sys; print(json.load(open("MANIFEST.json"))["files"].get(sys.argv[1], ""))' "$f")
    [ "$h" = "$want" ] || { echo "wycheproof: $f does not match MANIFEST.json (got $h); nothing replaced" >&2; exit 1; }
  fi
  entries+=("\"$f\": \"$h\"")
done
# Every download is verified (or, with --update, accepted) before any vendored file changes.
# Each file is compressed in the temp dir and moved into place whole, so a failure never leaves a
# truncated vendored file.
for f in "${FILES[@]}"; do gzip -9 -n -c "$tmp/$f.json" > "$tmp/$f.json.gz"; done
for f in "${FILES[@]}"; do mv "$tmp/$f.json.gz" "$f.json.gz"; done
if [ "$mode" = --update ]; then
  { printf '{\n  "source": "https://github.com/C2SP/wycheproof/tree/%s/testvectors_v1",\n  "commit": "%s",\n  "files": {\n' "$COMMIT" "$COMMIT"
    for i in "${!entries[@]}"; do printf '    %s%s\n' "${entries[$i]}" "$([ "$i" -lt $((${#entries[@]}-1)) ] && echo ,)"; done
    printf '  }\n}\n'; } > MANIFEST.json
  echo "fetched ${#FILES[@]} files at $COMMIT and rewrote MANIFEST.json"
else
  echo "fetched ${#FILES[@]} files at $COMMIT; all match MANIFEST.json"
fi
