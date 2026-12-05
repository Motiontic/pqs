"""Wycheproof runner for the Python SDK (vectors/wycheproof, C2SP/wycheproof testvectors_v1, pinned).

Each test group goes through PQL's own wrapper where one exists, so a wrong flag, encoding or check
there fails here. Where PQL inlines the pyca/cryptography call, the runner repeats that call with PQL's
algorithm and parameters: that tests the engine, not PQL's copy of the call, which the spec vectors
and the three-SDK conformance matrix pin instead. Per primitive:

    ML-KEM-1024          _suite.cnsa_kem_secret / cnsa_encaps / cnsa_decaps (PQL-CNSA)
    ML-KEM-768           _suite.xwing_encaps / xwing_decaps (X-Wing is PQL's only ML-KEM-768 use)
    ML-DSA-44            the webhooks Verifier's key import and verify call (context as given)
    ML-DSA-65            _suite.mldsa65_verify (tokens, empty ctx) / the composite call (ctx)
    ML-DSA-87            _suite.mldsa87_verify (PQL-CNSA)
    X25519               _suite.xwing_decaps with the vector's private key and ct_X = vector public
    Ed25519              the composite's Ed25519 key import and verify call
    AES-256-GCM          the seal/open AESGCM calls
    ECDH P-384           _suite.HighKemSecret + high_decaps (PQL-HIGH), ct_E = vector point
    ECDSA P-384 SHA-512  _suite.p384_public + _p384_verify_p1363 (PQL's own r/s range checks)
    ECDSA P-256 (ES256)  legacy.load_jwks + legacy._sig_ok
    RSA PKCS#1 v1.5      legacy.load_jwks + legacy._sig_ok (RS256)
    HKDF-SHA256 / 384    _suite.hkdf_sha256 / hkdf_sha384

valid must pass, invalid must be rejected, acceptable must match the allow-lists below; skips are
counted and printed by reason. The manifest hash of every file is checked before it is used.
"""

from __future__ import annotations

import base64
import collections
import gzip
import hashlib
import json
import re
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqlock import _suite as S
from pqlock import legacy
from pqlock import webhooks as W

DIR = Path(__file__).resolve().parents[3] / "vectors" / "wycheproof"
MANIFEST = json.loads((DIR / "MANIFEST.json").read_text())
H = bytes.fromhex


def load(name: str) -> dict:
    """Gunzip, check the manifest SHA-256 of the uncompressed file, parse."""
    want = MANIFEST["files"].get(name)
    if want is None:
        raise AssertionError(f"wycheproof: {name} is not in MANIFEST.json")
    raw = gzip.decompress((DIR / f"{name}.json.gz").read_bytes())
    got = hashlib.sha256(raw).hexdigest()
    if got != want:
        raise AssertionError(f"wycheproof: {name}.json does not match its MANIFEST.json hash; run vectors/wycheproof/fetch.sh")
    return json.loads(raw)


class Skip:
    """A case the engine API cannot express; the reason is printed with its count."""

    def __init__(self, reason: str) -> None:
        self.reason = reason


def verdict(fn) -> tuple[bool, bool]:
    """(accepted, correct) for verify calls: True/False, and any exception is a rejection."""
    try:
        return fn() is True, True
    except Exception:
        return False, True


def computes(fn, want: bytes) -> tuple[bool, bool]:
    """(accepted, correct) for calls that compute bytes: accepted when no exception."""
    try:
        out = fn()
    except Exception:
        return False, True
    return True, out == want


# ---- fixed keys for routing a primitive through a composed wrapper --------------------------------
FIXED_X_SK = x25519.X25519PrivateKey.from_private_bytes(b"\x42" * 32)
FIXED_X_PK = FIXED_X_SK.public_key().public_bytes_raw()
FIXED_CT_X = x25519.X25519PrivateKey.from_private_bytes(b"\x24" * 32).public_key().public_bytes_raw()
FIXED_SS_X = FIXED_X_SK.exchange(x25519.X25519PublicKey.from_public_bytes(FIXED_CT_X))
FIXED_XWING = S.XWingSecret(b"\x07" * 32)
FIXED_SS_M768, FIXED_CT_M768 = FIXED_XWING.sk_m.public_key().encapsulate()
FIXED_M1024_SEED = bytes(range(64))
FIXED_CT_M1024, FIXED_SS_M1024 = S.cnsa_encaps(S.cnsa_kem_secret(FIXED_M1024_SEED).public_key().public_bytes_raw())


def xwing_secret(sk_m, sk_x) -> S.XWingSecret:
    """An XWingSecret holding the given component keys (the class normally derives them from a seed)."""
    sec = object.__new__(S.XWingSecret)
    sec.sk_m, sec.sk_x = sk_m, sk_x
    sec.pk_x = sk_x.public_key().public_bytes_raw()
    sec.public = sk_m.public_key().public_bytes_raw() + sec.pk_x
    return sec


# ---- per-file runners: (group, case) -> (accepted, correct) | Skip ------------------------------
EXPANDED_DK = "MLKEMDecapsValidationTest with an expanded dk: PQL keys are 64-byte seeds, there is no expanded-key import"
FIXED_M_NOTE = "valid MLKEMEncapsTest: ek import + randomized encaps checked; K/c with the fixed m not expressible (no derandomized encaps API)"
DK_NOTE = "dk (expanded) not compared: PQL keeps only the seed"


def mlkem_decaps(bits: int):
    def run(_g, tc):
        seed = H(tc["seed"])
        if bits == 1024:
            def f():
                sk = S.cnsa_kem_secret(seed)
                if sk.public_key().public_bytes_raw() != H(tc.get("ek", "")):
                    return b"ek mismatch"
                return S.cnsa_decaps(sk, H(tc["c"]))
            return computes(f, H(tc["K"]))

        def g():  # X-Wing decaps with the vector's ML-KEM-768 key and a fixed X25519 half
            sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
            if sk_m.public_key().public_bytes_raw() != H(tc.get("ek", "")):
                return b"ek mismatch"
            return S.xwing_decaps(xwing_secret(sk_m, FIXED_X_SK), H(tc["c"]) + FIXED_CT_X)
        return computes(g, S.xwing_combiner(H(tc["K"]), FIXED_SS_X, FIXED_CT_X, FIXED_X_PK))
    return run


def mlkem_encaps(bits: int):
    def run(_g, tc):
        ek = H(tc["ek"])

        def f():  # a bad ek (length, non-reduced coefficient) must raise in PQL's encaps
            ct, ss = S.cnsa_encaps(ek) if bits == 1024 else S.xwing_encaps(ek + FIXED_X_PK)
            return len(ct) == (S.MLKEM1024_CT_LEN if bits == 1024 else S.XWING_CT_LEN) and len(ss) == 32
        return computes(f, True)
    return run


def mlkem_keygen(bits: int):
    def run(_g, tc):
        seed = H(tc["seed"])
        if bits == 1024:
            return computes(lambda: S.cnsa_kem_secret(seed).public_key().public_bytes_raw(), H(tc["ek"]))
        return computes(lambda: mlkem.MLKEM768PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw(), H(tc["ek"]))
    return run


def mlkem_semi(bits: int):
    def run(_g, tc):
        # Only the ciphertext-length cases are expressible: PQL's decaps must reject them with any key.
        if "IncorrectCiphertextLength" not in tc.get("flags", []):
            return Skip(EXPANDED_DK)
        c = H(tc["c"])
        if bits == 1024:
            return computes(lambda: S.cnsa_decaps(S.cnsa_kem_secret(FIXED_M1024_SEED), c), b"")
        return computes(lambda: S.xwing_decaps(FIXED_XWING, c + FIXED_CT_X), b"")
    return run


def mldsa44(g, tc):
    def f():
        pk = mldsa.MLDSA44PublicKey.from_public_bytes(H(g["publicKey"]))  # webhooks Verifier
        sig = H(tc["sig"])
        if len(sig) != W.SIGNATURE_LEN:  # webhooks rejects other lengths before the engine
            return False
        pk.verify(sig, H(tc["msg"]), H(tc.get("ctx", "")))
        return True
    return verdict(f)


def mldsa65(g, tc):
    pk, msg, sig, ctx = H(g["publicKey"]), H(tc["msg"]), H(tc["sig"]), H(tc.get("ctx", ""))
    if not ctx:
        return verdict(lambda: S.mldsa65_verify(pk, msg, sig))  # tokens: no context

    def f():  # composite: context = label; same engine call, length checked by the fixed split
        if len(sig) != S.MLDSA65_SIG_LEN:
            return False
        mldsa.MLDSA65PublicKey.from_public_bytes(pk).verify(sig, msg, ctx)
        return True
    return verdict(f)


def mldsa87(g, tc):
    return verdict(lambda: S.mldsa87_verify(H(g["publicKey"]), H(tc.get("ctx", "")), H(tc["msg"]), H(tc["sig"])))


def x25519_run(g, tc):
    if g["curve"] != "curve25519":
        return Skip(f"curve {g['curve']}")
    pub = H(tc["public"])

    def f():
        sec = xwing_secret(FIXED_XWING.sk_m, x25519.X25519PrivateKey.from_private_bytes(H(tc["private"])))
        out = S.xwing_decaps(sec, FIXED_CT_M768 + pub)
        return out == S.xwing_combiner(FIXED_SS_M768, H(tc["shared"]), pub, sec.pk_x)
    return computes(f, True)


def ed25519_run(g, tc):
    def f():
        if S.ed25519_small_order(H(g["publicKey"]["pk"])):  # check_public's import check
            return False
        pk = ed25519.Ed25519PublicKey.from_public_bytes(H(g["publicKey"]["pk"]))
        sig = H(tc["sig"])
        if len(sig) != S.ED25519_SIG_LEN:  # the composite signature is split at a fixed offset
            return False
        pk.verify(sig, H(tc["msg"]))
        return True
    return verdict(f)


def aes_gcm(g, tc):
    if g["keySize"] != 256 or g["ivSize"] != 96 or g["tagSize"] != 128:
        what = f"iv {g['ivSize'] if g['ivSize'] == 96 else 'not 96'}/tag {g['tagSize']}" if g["keySize"] == 256 else f"AES-{g['keySize']}"
        return Skip(f"{what}: PQL uses only AES-256, 96-bit nonce, 128-bit tag")
    key, iv, aad, body = H(tc["key"]), H(tc["iv"]), H(tc["aad"]), H(tc["ct"]) + H(tc["tag"])

    def f():
        pt = AESGCM(key).decrypt(iv, body, aad)  # open()
        return pt if AESGCM(key).encrypt(iv, pt, aad) == body else b"encrypt mismatch"  # seal()
    return computes(f, H(tc["msg"]))


P384_SPKI_ALG = H("301006072a8648ce3d020106052b81040022")  # ecPublicKey, secp384r1


def _tlv(b: bytes, o: int):
    if o + 2 > len(b):
        return None
    n, start = b[o + 1], o + 2
    if n == 0x81 and o + 3 <= len(b):
        n, start = b[o + 2], o + 3
    elif n == 0x82 and o + 4 <= len(b):
        n, start = int.from_bytes(b[o + 2:o + 4], "big"), o + 4
    elif n > 0x7F:
        return None
    return (b[o], start, start + n) if start + n <= len(b) else None


def p384_point_from_spki(der: bytes) -> bytes | None:
    """The BIT STRING of a DER SubjectPublicKeyInfo whose algorithm is P-384 named-curve, else None."""
    outer = _tlv(der, 0)
    if not outer or outer[0] != 0x30 or outer[2] != len(der):
        return None
    alg = _tlv(der, outer[1])
    if not alg or der[outer[1]:alg[2]] != P384_SPKI_ALG:
        return None
    bits = _tlv(der, alg[2])
    if not bits or bits[0] != 0x03 or bits[2] != outer[2] or bits[2] - bits[1] < 1 or der[bits[1]] != 0:
        return None
    return der[bits[1] + 1:bits[2]]


def ecdh_p384(g, tc):
    if g["curve"] != "secp384r1" or g["encoding"] != "asn":
        return Skip(f"curve {g['curve']}/{g['encoding']}")
    flags = tc.get("flags", [])
    if "InvalidAsn" in flags:
        return Skip("InvalidAsn: SPKI ASN.1 parsing; PQL carries raw SEC1 points")
    point = p384_point_from_spki(H(tc["public"]))
    if point is None:
        why = next((f for f in ("UnnamedCurve", "WrongCurve", "ModifiedGroup") if f in flags), ",".join(flags))
        return Skip(f"{why}: not a P-384 named-curve SPKI; PQL's encoding has no curve parameters")
    d = int(tc["private"], 16)
    if d.bit_length() > 384:
        return False, True
    scalar = d.to_bytes(48, "big")

    def f():  # PQL's own scalar range check and point checks run inside HighKemSecret / high_decaps
        sec = S.HighKemSecret(FIXED_M1024_SEED + scalar)
        out = S.high_decaps(sec, FIXED_CT_M1024 + point)
        return out == S.high_combiner(FIXED_SS_M1024, H(tc["shared"]), point, sec.pk_e)
    return computes(f, True)


def ecdsa_p384(g, tc):
    if g["publicKey"]["curve"] != "secp384r1" or g["sha"] != "SHA-512":
        return Skip(f"{g['publicKey']['curve']}/{g['sha']}")
    return verdict(lambda: S._p384_verify_p1363(S.p384_public(H(g["publicKey"]["uncompressed"])), H(tc["sig"]), H(tc["msg"])))


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def legacy_verify(jwk: dict, alg: str, msg: bytes, sig: bytes) -> bool:
    """The legacy module's own JWK import (with its limits) and its signature check."""
    (k,) = legacy.load_jwks({"keys": [jwk]})._keys
    return k.alg == alg and legacy._sig_ok(k, msg, sig)


def ecdsa_p256(g, tc):
    if g["publicKey"]["curve"] != "secp256r1" or g["sha"] != "SHA-256":
        return Skip(f"{g['publicKey']['curve']}/{g['sha']}")
    pt = H(g["publicKey"]["uncompressed"])  # some groups carry no publicKeyJwk
    jwk = {"kty": "EC", "crv": "P-256", "x": _b64u(pt[1:33]), "y": _b64u(pt[33:])}
    return verdict(lambda: legacy_verify(jwk, "ES256", H(tc["msg"]), H(tc["sig"])))


def rsa_run(g, tc):
    if g["sha"] != "SHA-256":
        return Skip(g["sha"])
    return verdict(lambda: legacy_verify(g["keyJwk"], "RS256", H(tc["msg"]), H(tc["sig"])))


def hkdf(fn):
    return lambda _g, tc: computes(lambda: fn(H(tc["ikm"]), H(tc["salt"]), H(tc["info"]), tc["size"]), H(tc["okm"]))


# ---- acceptable allow-lists: the first listed flag present on a case decides ------------------------
# pyca/cryptography (OpenSSL) refuses an all-zero X25519 output, so X-Wing decaps raises; spec/suites.md
# section 2 allows that. Every other acceptable class is computed per RFC 7748 (and the vector's shared
# value is checked through the combiner).
X25519_ALLOW = [
    ("ZeroSharedSecret", "reject"),  # all-zero output refused by OpenSSL; X-Wing open fails
    ("LowOrderPublic", "reject"),  # low-order points give the all-zero output above
    ("Twist", "accept"),  # RFC 7748 X25519 is defined on the twist; no validation required
    ("NonCanonicalPublic", "accept"),  # RFC 7748: top bit masked, non-canonical u reduced
    ("SmallPublicKey", "accept"),
    ("SpecialPublicKey", "accept"),
    ("EdgeCaseShared", "accept"),
    ("EdgeCaseMultiplication", "accept"),
    ("Ktv", "accept"),
]
# RFC 8032 leaves small- and mixed-order public keys to the verifier. PQL refuses small-order public
# keys itself at import (a constant table, the same in every SDK), so the answer does not depend on
# the engine. Otherwise pyca's OpenSSL verifies cofactorless.
ED25519_ALLOW = [
    ("SmallOrderPublicKey", "reject"),
    ("MixedOrderPublicKey", "accept"),  # cofactorless verification
]
# PQL accepts only the 97-byte uncompressed SEC1 form (spec/suites.md section 6.1).
ECDH_ALLOW = [("CompressedPublic", "reject")]
# OpenSSL compares the full DER DigestInfo; one without the NULL parameter is refused.
RSA_ALLOW = [("MissingNull", "reject")]

FILES = {
    "mlkem_768_test": (mlkem_decaps(768), [], {}),
    "mlkem_768_encaps_test": (mlkem_encaps(768), [], {FIXED_M_NOTE: lambda tc: tc["result"] == "valid"}),
    "mlkem_768_keygen_seed_test": (mlkem_keygen(768), [], {DK_NOTE: lambda tc: True}),
    "mlkem_768_semi_expanded_decaps_test": (mlkem_semi(768), [], {}),
    "mlkem_1024_test": (mlkem_decaps(1024), [], {}),
    "mlkem_1024_encaps_test": (mlkem_encaps(1024), [], {FIXED_M_NOTE: lambda tc: tc["result"] == "valid"}),
    "mlkem_1024_keygen_seed_test": (mlkem_keygen(1024), [], {DK_NOTE: lambda tc: True}),
    "mlkem_1024_semi_expanded_decaps_test": (mlkem_semi(1024), [], {}),
    "mldsa_44_verify_test": (mldsa44, [], {}),
    "mldsa_65_verify_test": (mldsa65, [], {}),
    "mldsa_87_verify_test": (mldsa87, [], {}),
    "x25519_test": (x25519_run, X25519_ALLOW, {}),
    "ed25519_test": (ed25519_run, ED25519_ALLOW, {}),
    "aes_gcm_test": (aes_gcm, [], {}),
    "ecdh_secp384r1_test": (ecdh_p384, ECDH_ALLOW, {}),
    "ecdsa_secp384r1_sha512_p1363_test": (ecdsa_p384, [], {}),
    "ecdsa_secp256r1_sha256_p1363_test": (ecdsa_p256, [], {}),
    "hkdf_sha256_test": (hkdf(S.hkdf_sha256), [], {}),
    "hkdf_sha384_test": (hkdf(S.hkdf_sha384), [], {}),
    **{f"rsa_signature_{b}_sha256_test": (rsa_run, RSA_ALLOW, {}) for b in (2048, 3072, 4096, 8192)},
}


def run_file(name: str, run, allow, notes) -> tuple[list[str], int]:
    data = load(name)
    passed = rejected = total = 0
    acceptable: collections.Counter = collections.Counter()
    skipped: collections.Counter = collections.Counter()
    noted: collections.Counter = collections.Counter()
    failures: list[str] = []
    for g in data["testGroups"]:
        for tc in g["tests"]:
            total += 1
            flags = tc.get("flags", [])
            r = run(g, tc)
            if isinstance(r, Skip):
                skipped[r.reason] += 1
                continue
            noted.update(n for n, when in notes.items() if when(tc))
            accepted, correct = r
            what = f"tcId {tc['tcId']} ({tc['result']}{' ' + ','.join(flags) if flags else ''}{': ' + tc['comment'] if tc.get('comment') else ''})"
            if accepted and not correct:
                failures.append(f"{what}: accepted with a WRONG output")
            elif tc["result"] == "valid":
                if accepted:
                    passed += 1
                else:
                    failures.append(f"{what}: valid case REJECTED")
            elif tc["result"] == "invalid":
                if not accepted:
                    rejected += 1
                else:
                    failures.append(f"{what}: invalid case ACCEPTED")
            else:
                got = "accept" if accepted else "reject"
                rule = next(((f, e) for f, e in allow if f in flags), None)
                if rule is None:
                    failures.append(f"{what}: acceptable case ({got}) has no allow-list entry")
                elif rule[1] != got:
                    failures.append(f"{what}: allow-list says {rule[1]} for {rule[0]}, got {got}")
                else:
                    acceptable[f"{rule[0]}:{got}"] += 1

    def fmt(c: collections.Counter) -> str:
        return f" [{'; '.join(f'{k}: {v}' for k, v in c.items())}]" if c else ""

    print(
        f"wycheproof py {name}: passed {passed}, rejected-as-expected {rejected}, acceptable {sum(acceptable.values())}{fmt(acceptable)}, "
        f"skipped {sum(skipped.values())}{fmt(skipped)}{', notes' + fmt(noted) if noted else ''}"
    )
    if passed + rejected + sum(acceptable.values()) + sum(skipped.values()) + len(failures) != total:
        failures.append("internal: a case was neither counted nor failed")
    if total != data["numberOfTests"]:
        failures.append(f"numberOfTests {data['numberOfTests']} but {total} cases")
    return failures, total


class Wycheproof(unittest.TestCase):
    def test_manifest(self) -> None:
        self.assertRegex(MANIFEST["commit"], re.compile(r"^[0-9a-f]{40}$"))
        self.assertEqual(sorted(MANIFEST["files"]), sorted(FILES))


def _make(name: str, spec):
    def test(self: unittest.TestCase) -> None:
        failures, _ = run_file(name, *spec)
        self.assertEqual(failures, [], f"{name}: {len(failures)} real failure(s)")
    return test


for _name, _spec in FILES.items():
    setattr(Wycheproof, f"test_{_name}", _make(_name, _spec))


if __name__ == "__main__":
    unittest.main()
