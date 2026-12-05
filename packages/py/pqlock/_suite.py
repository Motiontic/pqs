"""PQL suite compositions (spec/suites.md, spec/keyset.md). Internal: not part of the public API.

PQL never implements primitive math. Every primitive here comes from pyca/cryptography (OpenSSL):
ML-KEM-768/1024, ML-DSA-65/87, X25519, Ed25519, P-384 (ECDH, ECDSA), SHAKE256, SHA3-256, SHA-256,
SHA-384, SHA-512, HKDF-SHA256/384. This file only composes them, byte for byte as the spec says.
"""

from __future__ import annotations

import base64
import binascii
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import fips as _fips

# ---- identifiers -------------------------------------------------------------------------------
VERSION = 0x00
SUITE_DEFAULT = 0x0001
SUITE_HIGH = 0x0002
SUITE_CNSA = 0x0003
SUITE_LEGACY = 0x00FF
# Suites this SDK seals, signs, opens and verifies with (suites.md table). PQL-LEGACY is not one.
SUITE_NAMES = {"PQL-DEFAULT": SUITE_DEFAULT, "PQL-HIGH": SUITE_HIGH, "PQL-CNSA": SUITE_CNSA}
SUITE_IDS = frozenset(SUITE_NAMES.values())
SUITE_BY_ID = {v: k for k, v in SUITE_NAMES.items()}
# Token keys exist only for PQL-DEFAULT in v0.1 (suites.md, top).
TOKEN_SUITES = frozenset({SUITE_DEFAULT})
PURPOSES = {"seal": 0x01, "sign": 0x02, "token": 0x03}
KID_LEN = 8
KID_LABEL = b"PQL1 kid"

# ---- X-Wing (suites.md section 2) --------------------------------------------------------------
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # "\./" || "/^\"
XWING_SEED_LEN = 32
XWING_PK_LEN = 1216
XWING_CT_LEN = 1120
MLKEM_PK_LEN = 1184
MLKEM_CT_LEN = 1088

# ---- composite ML-DSA-65 + Ed25519 (suites.md section 3) ---------------------------------------
COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"
COMPOSITE_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
COMPOSITE_SEED_LEN = 64
MLDSA65_SEED_LEN = 32
MLDSA65_PK_LEN = 1952
MLDSA65_SIG_LEN = 3309
ED25519_PK_LEN = 32
ED25519_SIG_LEN = 64
COMPOSITE_PK_LEN = MLDSA65_PK_LEN + ED25519_PK_LEN  # 1984
COMPOSITE_SIG_LEN = MLDSA65_SIG_LEN + ED25519_SIG_LEN  # 3373

# ---- PQL-HIGH / PQL-CNSA (suites.md sections 6-8) ------------------------------------------------
P384_N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
P384_SK_LEN = 48
P384_PK_LEN = 97
P384_SIG_LEN = 96
MLKEM1024_SEED_LEN = 64
MLKEM1024_PK_LEN = 1568
MLKEM1024_CT_LEN = 1568
MLDSA87_SEED_LEN = 32
MLDSA87_PK_LEN = 2592
MLDSA87_SIG_LEN = 4627
HIGH_KEM_LABEL = b"PQL-HIGH MLKEM1024-P384"
COMPOSITE87_LABEL = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512"

HIGH_SEAL_SECRET_LEN = MLKEM1024_SEED_LEN + P384_SK_LEN  # 112
HIGH_SEAL_PK_LEN = MLKEM1024_PK_LEN + P384_PK_LEN  # 1665
HIGH_KEM_CT_LEN = MLKEM1024_CT_LEN + P384_PK_LEN  # 1665
HIGH_SIGN_SECRET_LEN = MLDSA87_SEED_LEN + P384_SK_LEN  # 80
HIGH_SIGN_PK_LEN = MLDSA87_PK_LEN + P384_PK_LEN  # 2689
HIGH_SIG_LEN = MLDSA87_SIG_LEN + P384_SIG_LEN  # 4723

# Secret / public lengths per purpose for PQL-DEFAULT (keyset.md section 1).
SECRET_LEN = {"seal": XWING_SEED_LEN, "sign": COMPOSITE_SEED_LEN, "token": MLDSA65_SEED_LEN}
PUBLIC_LEN = {"seal": XWING_PK_LEN, "sign": COMPOSITE_PK_LEN, "token": MLDSA65_PK_LEN}

# Per-suite sizes (suites.md section 8). Token keys are PQL-DEFAULT only.
SIZES = {
    SUITE_DEFAULT: {
        "seal_secret": XWING_SEED_LEN, "seal_public": XWING_PK_LEN, "kem_ct": XWING_CT_LEN,
        "sign_secret": COMPOSITE_SEED_LEN, "sign_public": COMPOSITE_PK_LEN, "sig_body": COMPOSITE_SIG_LEN,
    },
    SUITE_HIGH: {
        "seal_secret": HIGH_SEAL_SECRET_LEN, "seal_public": HIGH_SEAL_PK_LEN, "kem_ct": HIGH_KEM_CT_LEN,
        "sign_secret": HIGH_SIGN_SECRET_LEN, "sign_public": HIGH_SIGN_PK_LEN, "sig_body": HIGH_SIG_LEN,
    },
    SUITE_CNSA: {
        "seal_secret": MLKEM1024_SEED_LEN, "seal_public": MLKEM1024_PK_LEN, "kem_ct": MLKEM1024_CT_LEN,
        "sign_secret": MLDSA87_SEED_LEN, "sign_public": MLDSA87_PK_LEN, "sig_body": MLDSA87_SIG_LEN,
    },
}


def _check_suite_purpose(suite: int, purpose: str) -> None:
    if suite not in SUITE_IDS:
        raise ValueError("unsupported suite")
    if purpose == "token":
        if suite not in TOKEN_SUITES:
            raise ValueError("token keys are PQL-DEFAULT only")
    elif purpose not in ("seal", "sign"):
        raise ValueError("unknown purpose")


def secret_len(suite: int, purpose: str) -> int:
    _check_suite_purpose(suite, purpose)
    return SECRET_LEN["token"] if purpose == "token" else SIZES[suite][purpose + "_secret"]


def public_len(suite: int, purpose: str) -> int:
    _check_suite_purpose(suite, purpose)
    return PUBLIC_LEN["token"] if purpose == "token" else SIZES[suite][purpose + "_public"]


def kem_ct_len(suite: int) -> int:
    return SIZES[suite]["kem_ct"]


def sig_body_len(suite: int) -> int:
    return SIZES[suite]["sig_body"]


def _digest(alg: hashes.HashAlgorithm, data: bytes) -> bytes:
    h = hashes.Hash(alg)
    h.update(data)
    return h.finalize()


def sha256(data: bytes) -> bytes:
    return _digest(hashes.SHA256(), data)


def sha512(data: bytes) -> bytes:
    return _digest(hashes.SHA512(), data)


def sha3_256(data: bytes) -> bytes:
    return _digest(hashes.SHA3_256(), data)


def shake256(data: bytes, n: int) -> bytes:
    return _digest(hashes.SHAKE256(digest_size=n), data)


def sha384(data: bytes) -> bytes:
    return _digest(hashes.SHA384(), data)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def hkdf_sha384(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA384(), length=length, salt=salt, info=info).derive(ikm)


def header_hash(suite: int, header: bytes) -> bytes:
    """``th`` of the seal key schedule: SHA-256 for PQL-DEFAULT, SHA-384 for PQL-HIGH / PQL-CNSA."""
    return sha256(header) if suite == SUITE_DEFAULT else sha384(header)


def fips_seal_check(suite: int) -> None:
    """The FIPS choke point for sealing: every KEM encapsulation, decapsulation and seal key
    schedule passes here. In FIPS mode only PQL-CNSA may seal or open (pqlock.fips)."""
    _fips._check_seal_suite(SUITE_BY_ID.get(suite, f"suite 0x{suite:04x}"))


def seal_hkdf(suite: int, ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    fips_seal_check(suite)
    if suite == SUITE_DEFAULT:
        return hkdf_sha256(ikm, salt, info, length)
    if suite in (SUITE_HIGH, SUITE_CNSA):
        return hkdf_sha384(ikm, salt, info, length)
    raise ValueError("unsupported suite")


def u16(n: int) -> bytes:
    return n.to_bytes(2, "big")


# ---- key ids (keyset.md section 2) ---------------------------------------------------------------
def kid(suite: int, purpose: str, public: bytes) -> bytes:
    return sha256(KID_LABEL + u16(suite) + bytes([PURPOSES[purpose]]) + public)[:KID_LEN]


# ---- X-Wing ----------------------------------------------------------------------------------------
class XWingSecret:
    """Expanded X-Wing secret key. Holds engine key objects only, never prints the seed."""

    __slots__ = ("sk_m", "sk_x", "pk_x", "public")

    def __init__(self, seed: bytes) -> None:
        if len(seed) != XWING_SEED_LEN:
            raise ValueError("x-wing seed must be 32 bytes")
        expanded = shake256(seed, 96)
        self.sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[0:64])  # d || z (FIPS 203)
        self.sk_x = x25519.X25519PrivateKey.from_private_bytes(expanded[64:96])
        self.pk_x = self.sk_x.public_key().public_bytes_raw()
        self.public = self.sk_m.public_key().public_bytes_raw() + self.pk_x

    def __repr__(self) -> str:
        return "XWingSecret(<redacted>)"


def xwing_public(seed: bytes) -> bytes:
    return XWingSecret(seed).public


def xwing_combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL)


def xwing_encaps(public: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret). Randomness comes from the engine."""
    if len(public) != XWING_PK_LEN:
        raise ValueError("bad x-wing public key")
    pk_m = mlkem.MLKEM768PublicKey.from_public_bytes(public[:MLKEM_PK_LEN])
    pk_x = public[MLKEM_PK_LEN:]
    ss_m, ct_m = pk_m.encapsulate()
    ek_x = x25519.X25519PrivateKey.generate()
    ct_x = ek_x.public_key().public_bytes_raw()
    ss_x = ek_x.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
    return ct_m + ct_x, xwing_combiner(ss_m, ss_x, ct_x, pk_x)


def xwing_decaps(secret: XWingSecret, ciphertext: bytes) -> bytes:
    if len(ciphertext) != XWING_CT_LEN:
        raise ValueError("bad x-wing ciphertext")
    ct_m, ct_x = ciphertext[:MLKEM_CT_LEN], ciphertext[MLKEM_CT_LEN:]
    ss_m = secret.sk_m.decapsulate(ct_m)  # implicit rejection
    ss_x = secret.sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))  # raises on all-zero
    return xwing_combiner(ss_m, ss_x, ct_x, secret.pk_x)


# ---- composite ML-DSA-65 + Ed25519 ---------------------------------------------------------------
class CompositeSecret:
    __slots__ = ("sk_d", "sk_e", "public")

    def __init__(self, seed: bytes) -> None:
        if len(seed) != COMPOSITE_SEED_LEN:
            raise ValueError("composite seed must be 64 bytes")
        self.sk_d = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed[:32])
        self.sk_e = ed25519.Ed25519PrivateKey.from_private_bytes(seed[32:])
        self.public = self.sk_d.public_key().public_bytes_raw() + self.sk_e.public_key().public_bytes_raw()

    def __repr__(self) -> str:
        return "CompositeSecret(<redacted>)"


def composite_public(seed: bytes) -> bytes:
    return CompositeSecret(seed).public


def composite_message(ctx: bytes, message: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("ctx too long")
    return COMPOSITE_PREFIX + COMPOSITE_LABEL + bytes([len(ctx)]) + ctx + sha512(message)


def composite_sign(secret: CompositeSecret, ctx: bytes, message: bytes) -> bytes:
    mp = composite_message(ctx, message)
    return secret.sk_d.sign(mp, COMPOSITE_LABEL) + secret.sk_e.sign(mp)


# The Ed25519 public keys of small order (libsodium's blocklist: canonical and non-canonical
# encodings), compared with the sign bit cleared. Engines disagree on whether to accept them, so PQL
# refuses them itself and every SDK gives the same answer. A table compare, not curve math.
_ED25519_SMALL_ORDER = frozenset(
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)


def ed25519_small_order(pk: bytes) -> bool:
    """True if a 32-byte Ed25519 public key has small order (public data: no constant time needed)."""
    return len(pk) == ED25519_PK_LEN and (pk[:31] + bytes([pk[31] & 0x7F])) in _ED25519_SMALL_ORDER


def composite_verify(public: bytes, ctx: bytes, message: bytes, signature: bytes) -> bool:
    """True iff both halves verify. Both halves are always evaluated."""
    if len(public) != COMPOSITE_PK_LEN or len(signature) != COMPOSITE_SIG_LEN:
        return False
    if ed25519_small_order(public[MLDSA65_PK_LEN:]):
        return False
    mp = composite_message(ctx, message)
    pk_d = mldsa.MLDSA65PublicKey.from_public_bytes(public[:MLDSA65_PK_LEN])
    pk_e = ed25519.Ed25519PublicKey.from_public_bytes(public[MLDSA65_PK_LEN:])
    ok_d = ok_e = True
    try:
        pk_d.verify(signature[:MLDSA65_SIG_LEN], mp, COMPOSITE_LABEL)
    except InvalidSignature:
        ok_d = False
    try:
        pk_e.verify(signature[MLDSA65_SIG_LEN:], mp)
    except InvalidSignature:
        ok_e = False
    return ok_d and ok_e


# ---- ML-DSA-65 token keys (suites.md section 4) --------------------------------------------------
def mldsa65_secret(seed: bytes) -> mldsa.MLDSA65PrivateKey:
    if len(seed) != MLDSA65_SEED_LEN:
        raise ValueError("ml-dsa-65 seed must be 32 bytes")
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)


def mldsa65_public(seed: bytes) -> bytes:
    return mldsa65_secret(seed).public_key().public_bytes_raw()


def mldsa65_verify(public: bytes, data: bytes, signature: bytes) -> bool:
    if len(public) != MLDSA65_PK_LEN or len(signature) != MLDSA65_SIG_LEN:
        return False
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public).verify(signature, data)
    except InvalidSignature:
        return False
    return True


# ---- P-384 encodings (suites.md section 6.1) -------------------------------------------------------
_P384 = ec.SECP384R1()


def p384_private(scalar: bytes) -> ec.EllipticCurvePrivateKey:
    """A 48-byte big-endian scalar with 1 <= d < n, range-checked here before the engine sees it."""
    if len(scalar) != P384_SK_LEN:
        raise ValueError("p-384 scalar must be 48 bytes")
    d = int.from_bytes(scalar, "big")
    if not 1 <= d < P384_N:
        raise ValueError("p-384 scalar out of range")
    return ec.derive_private_key(d, _P384)


def p384_public(point: bytes) -> ec.EllipticCurvePublicKey:
    """A 97-byte SEC1 uncompressed point. Compressed (0x02/0x03) and hybrid (0x06/0x07) forms are
    rejected here even though the engine would accept them; the engine checks the curve equation."""
    if len(point) != P384_PK_LEN or point[0] != 0x04:
        raise ValueError("p-384 point must be 97-byte uncompressed SEC1")
    return ec.EllipticCurvePublicKey.from_encoded_point(_P384, point)


def p384_point_bytes(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


# ---- PQL-HIGH KEM: ML-KEM-1024 + P-384 (suites.md section 6.2) -----------------------------------
class HighKemSecret:
    __slots__ = ("sk_m", "sk_e", "pk_e", "public")

    def __init__(self, secret: bytes) -> None:
        if len(secret) != HIGH_SEAL_SECRET_LEN:
            raise ValueError("pql-high seal secret must be 112 bytes")
        self.sk_m = mlkem.MLKEM1024PrivateKey.from_seed_bytes(secret[:MLKEM1024_SEED_LEN])  # d || z
        self.sk_e = p384_private(secret[MLKEM1024_SEED_LEN:])
        self.pk_e = p384_point_bytes(self.sk_e.public_key())
        self.public = self.sk_m.public_key().public_bytes_raw() + self.pk_e

    def __repr__(self) -> str:
        return "HighKemSecret(<redacted>)"


def high_combiner(ss_m: bytes, ss_e: bytes, ct_e: bytes, pk_e: bytes) -> bytes:
    return sha3_256(ss_m + ss_e + ct_e + pk_e + HIGH_KEM_LABEL)


def high_encaps(public: bytes) -> tuple[bytes, bytes]:
    if len(public) != HIGH_SEAL_PK_LEN:
        raise ValueError("bad pql-high public key")
    pk_m = mlkem.MLKEM1024PublicKey.from_public_bytes(public[:MLKEM1024_PK_LEN])
    pk_e = public[MLKEM1024_PK_LEN:]
    pk_e_key = p384_public(pk_e)
    ss_m, ct_m = pk_m.encapsulate()
    eph = ec.generate_private_key(_P384)
    ct_e = p384_point_bytes(eph.public_key())
    ss_e = eph.exchange(ec.ECDH(), pk_e_key)  # x-coordinate, 48 bytes
    return ct_m + ct_e, high_combiner(ss_m, ss_e, ct_e, pk_e)


def high_decaps(secret: HighKemSecret, ciphertext: bytes) -> bytes:
    if len(ciphertext) != HIGH_KEM_CT_LEN:
        raise ValueError("bad pql-high kem ciphertext")
    ct_m, ct_e = ciphertext[:MLKEM1024_CT_LEN], ciphertext[MLKEM1024_CT_LEN:]
    ss_m = secret.sk_m.decapsulate(ct_m)  # implicit rejection
    ss_e = secret.sk_e.exchange(ec.ECDH(), p384_public(ct_e))
    return high_combiner(ss_m, ss_e, ct_e, secret.pk_e)


# ---- PQL-CNSA KEM: ML-KEM-1024 (suites.md section 7.1) --------------------------------------------
def cnsa_kem_secret(secret: bytes) -> mlkem.MLKEM1024PrivateKey:
    if len(secret) != MLKEM1024_SEED_LEN:
        raise ValueError("pql-cnsa seal secret must be 64 bytes")
    return mlkem.MLKEM1024PrivateKey.from_seed_bytes(secret)


def cnsa_encaps(public: bytes) -> tuple[bytes, bytes]:
    if len(public) != MLKEM1024_PK_LEN:
        raise ValueError("bad pql-cnsa public key")
    ss, ct = mlkem.MLKEM1024PublicKey.from_public_bytes(public).encapsulate()
    return ct, ss


def cnsa_decaps(secret: mlkem.MLKEM1024PrivateKey, ciphertext: bytes) -> bytes:
    if len(ciphertext) != MLKEM1024_CT_LEN:
        raise ValueError("bad pql-cnsa kem ciphertext")
    return secret.decapsulate(ciphertext)


# ---- suite-generic KEM ---------------------------------------------------------------------------
def kem_encaps(suite: int, public: bytes) -> tuple[bytes, bytes]:
    """Returns (kem_ciphertext, shared_secret) for the suite."""
    fips_seal_check(suite)
    if suite == SUITE_DEFAULT:
        return xwing_encaps(public)
    if suite == SUITE_HIGH:
        return high_encaps(public)
    if suite == SUITE_CNSA:
        return cnsa_encaps(public)
    raise ValueError("unsupported suite")


def kem_decaps(suite: int, secret: bytes, ciphertext: bytes) -> bytes:
    fips_seal_check(suite)
    if suite == SUITE_DEFAULT:
        return xwing_decaps(XWingSecret(secret), ciphertext)
    if suite == SUITE_HIGH:
        return high_decaps(HighKemSecret(secret), ciphertext)
    if suite == SUITE_CNSA:
        return cnsa_decaps(cnsa_kem_secret(secret), ciphertext)
    raise ValueError("unsupported suite")


# ---- PQL-HIGH sign: composite ML-DSA-87 + ECDSA-P384-SHA512 (suites.md section 6.3) -------------
class Composite87Secret:
    __slots__ = ("sk_d", "sk_e", "public")

    def __init__(self, secret: bytes) -> None:
        if len(secret) != HIGH_SIGN_SECRET_LEN:
            raise ValueError("pql-high sign secret must be 80 bytes")
        self.sk_d = mldsa.MLDSA87PrivateKey.from_seed_bytes(secret[:MLDSA87_SEED_LEN])
        self.sk_e = p384_private(secret[MLDSA87_SEED_LEN:])
        self.public = self.sk_d.public_key().public_bytes_raw() + p384_point_bytes(self.sk_e.public_key())

    def __repr__(self) -> str:
        return "Composite87Secret(<redacted>)"


def composite87_message(ctx: bytes, message: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("ctx too long")
    return COMPOSITE_PREFIX + COMPOSITE87_LABEL + bytes([len(ctx)]) + ctx + sha512(message)


def composite87_sign(secret: Composite87Secret, ctx: bytes, message: bytes) -> bytes:
    mp = composite87_message(ctx, message)
    sig_d = secret.sk_d.sign(mp, COMPOSITE87_LABEL)
    r, s = decode_dss_signature(secret.sk_e.sign(mp, ec.ECDSA(hashes.SHA512())))
    return sig_d + r.to_bytes(P384_SK_LEN, "big") + s.to_bytes(P384_SK_LEN, "big")


def _p384_verify_p1363(pk: ec.EllipticCurvePublicKey, sig: bytes, data: bytes) -> bool:
    """ECDSA-P384-SHA512 over ``data`` with an IEEE P1363 ``r || s`` signature. r and s outside
    [1, n) are a failed verification, never an exception."""
    if len(sig) != P384_SIG_LEN:
        return False
    r = int.from_bytes(sig[:P384_SK_LEN], "big")
    s = int.from_bytes(sig[P384_SK_LEN:], "big")
    if not (1 <= r < P384_N and 1 <= s < P384_N):
        return False
    try:
        pk.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA512()))
    except InvalidSignature:
        return False
    return True


def composite87_verify(public: bytes, ctx: bytes, message: bytes, signature: bytes) -> bool:
    """True iff both halves verify. Both halves are always evaluated."""
    if len(public) != HIGH_SIGN_PK_LEN or len(signature) != HIGH_SIG_LEN:
        return False
    mp = composite87_message(ctx, message)
    pk_d = mldsa.MLDSA87PublicKey.from_public_bytes(public[:MLDSA87_PK_LEN])
    pk_e = p384_public(public[MLDSA87_PK_LEN:])
    ok_d = True
    try:
        pk_d.verify(signature[:MLDSA87_SIG_LEN], mp, COMPOSITE87_LABEL)
    except InvalidSignature:
        ok_d = False
    ok_e = _p384_verify_p1363(pk_e, signature[MLDSA87_SIG_LEN:], mp)
    return ok_d and ok_e


# ---- PQL-CNSA sign: ML-DSA-87 (suites.md section 7.2) ---------------------------------------------
def mldsa87_secret(seed: bytes) -> mldsa.MLDSA87PrivateKey:
    if len(seed) != MLDSA87_SEED_LEN:
        raise ValueError("ml-dsa-87 seed must be 32 bytes")
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)


def mldsa87_verify(public: bytes, ctx: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != MLDSA87_PK_LEN or len(signature) != MLDSA87_SIG_LEN:
        return False
    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(public).verify(signature, message, ctx)
    except InvalidSignature:
        return False
    return True


# ---- suite-generic sign / verify (ctx is always the 15-byte sig_header) ---------------------------
def sign_body(suite: int, secret: bytes, ctx: bytes, message: bytes) -> bytes:
    if suite == SUITE_DEFAULT:
        return composite_sign(CompositeSecret(secret), ctx, message)
    if suite == SUITE_HIGH:
        return composite87_sign(Composite87Secret(secret), ctx, message)
    if suite == SUITE_CNSA:
        return mldsa87_secret(secret).sign(message, ctx)
    raise ValueError("unsupported suite")


def verify_body(suite: int, public: bytes, ctx: bytes, message: bytes, body: bytes) -> bool:
    if suite == SUITE_DEFAULT:
        return composite_verify(public, ctx, message, body)
    if suite == SUITE_HIGH:
        return composite87_verify(public, ctx, message, body)
    if suite == SUITE_CNSA:
        return mldsa87_verify(public, ctx, message, body)
    return False


# ---- keys -----------------------------------------------------------------------------------------
def public_from_secret(purpose: str, secret: bytes, suite: int = SUITE_DEFAULT) -> bytes:
    """Derive the public key. Raises ValueError for a bad secret or an unsupported suite/purpose."""
    _check_suite_purpose(suite, purpose)
    if purpose == "token":
        return mldsa65_public(secret)
    if suite == SUITE_DEFAULT:
        return xwing_public(secret) if purpose == "seal" else composite_public(secret)
    if suite == SUITE_HIGH:
        return HighKemSecret(secret).public if purpose == "seal" else Composite87Secret(secret).public
    if purpose == "seal":
        return cnsa_kem_secret(secret).public_key().public_bytes_raw()
    return mldsa87_secret(secret).public_key().public_bytes_raw()


def check_public(suite: int, purpose: str, public: bytes) -> None:
    """Structural check of a PQL-HIGH / PQL-CNSA public key through the engine (lengths, the P-384
    point encoding and curve membership, ML-KEM / ML-DSA key import). Raises ValueError.
    PQL-DEFAULT public keys are checked by length, and sign keys also for a small-order Ed25519 half."""
    if len(public) != public_len(suite, purpose):
        raise ValueError("public key has the wrong length")
    if suite == SUITE_DEFAULT and purpose == "sign" and ed25519_small_order(public[MLDSA65_PK_LEN:]):
        raise ValueError("Ed25519 public key has small order")
    if suite == SUITE_HIGH:
        if purpose == "seal":
            mlkem.MLKEM1024PublicKey.from_public_bytes(public[:MLKEM1024_PK_LEN])
            p384_public(public[MLKEM1024_PK_LEN:])
        else:
            mldsa.MLDSA87PublicKey.from_public_bytes(public[:MLDSA87_PK_LEN])
            p384_public(public[MLDSA87_PK_LEN:])
    elif suite == SUITE_CNSA:
        if purpose == "seal":
            mlkem.MLKEM1024PublicKey.from_public_bytes(public)
        else:
            mldsa.MLDSA87PublicKey.from_public_bytes(public)


# ---- base64url (envelope.md section 4) -------------------------------------------------------------
_B64U = re.compile(r"[A-Za-z0-9_-]*")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def from_b64u(text: str) -> bytes:
    """Strict unpadded base64url: right alphabet, no padding or whitespace, canonical trailing bits."""
    if not isinstance(text, str) or not _B64U.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("bad base64url")
    try:
        out = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("bad base64url") from None
    if b64u(out) != text:
        raise ValueError("non-canonical base64url")
    return out
