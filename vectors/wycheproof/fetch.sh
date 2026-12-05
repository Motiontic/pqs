#!/usr/bin/env bash
# Reproduce vectors/wycheproof/*.json.gz from C2SP/wycheproof at the pinned commit and (re)write
# MANIFEST.json. With --check, only verify the vendored files against MANIFEST.json.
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

if [ "${1:-}" = "--check" ]; then
  python3 - <<'PY'
import gzip, hashlib, json, sys
m = json.load(open("MANIFEST.json"))
bad = [f for f, h in m["files"].items() if hashlib.sha256(gzip.open(f + ".json.gz").read()).hexdigest() != h]
print("wycheproof: %d files, commit %s, %s" % (len(m["files"]), m["commit"][:12], "MISMATCH " + " ".join(bad) if bad else "hashes ok"))
sys.exit(1 if bad else 0)
PY
  exit
fi

entries=()
for f in "${FILES[@]}"; do
  curl -fsSL "https://raw.githubusercontent.com/C2SP/wycheproof/$COMMIT/testvectors_v1/$f.json" -o "$f.json"
  h=$(sha < "$f.json")
  gzip -9 -n -f "$f.json"
  entries+=("\"$f\": \"$h\"")
done
{ printf '{\n  "source": "https://github.com/C2SP/wycheproof/tree/%s/testvectors_v1",\n  "commit": "%s",\n  "files": {\n' "$COMMIT" "$COMMIT"
  for i in "${!entries[@]}"; do printf '    %s%s\n' "${entries[$i]}" "$([ "$i" -lt $((${#entries[@]}-1)) ] && echo ,)"; done
  printf '  }\n}\n'; } > MANIFEST.json
echo "fetched ${#FILES[@]} files at $COMMIT"
