"""PQS-DEFAULT compositions (spec/suites.md, spec/keyset.md). Internal: not part of the public API.

PQS never implements primitive math. Every primitive here comes from pyca/cryptography (OpenSSL):
ML-KEM-768, ML-DSA-65, X25519, Ed25519, SHAKE256, SHA3-256, SHA-256, SHA-512, HKDF-SHA256.
This file only composes them, byte for byte as the spec says.
"""

from __future__ import annotations

import base64
import binascii
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---- identifiers -------------------------------------------------------------------------------
VERSION = 0x00
SUITE_DEFAULT = 0x0001
SUITE_LEGACY = 0x00FF
SUITE_NAMES = {"PQS-DEFAULT": SUITE_DEFAULT}  # the only suite v0 implements
PURPOSES = {"seal": 0x01, "sign": 0x02, "token": 0x03}
KID_LEN = 8
KID_LABEL = b"PQS1 kid"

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

# Secret / public lengths per purpose (keyset.md section 1).
SECRET_LEN = {"seal": XWING_SEED_LEN, "sign": COMPOSITE_SEED_LEN, "token": MLDSA65_SEED_LEN}
PUBLIC_LEN = {"seal": XWING_PK_LEN, "sign": COMPOSITE_PK_LEN, "token": MLDSA65_PK_LEN}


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


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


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


def composite_verify(public: bytes, ctx: bytes, message: bytes, signature: bytes) -> bool:
    """True iff both halves verify. Both halves are always evaluated."""
    if len(public) != COMPOSITE_PK_LEN or len(signature) != COMPOSITE_SIG_LEN:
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


def public_from_secret(purpose: str, secret: bytes) -> bytes:
    if purpose == "seal":
        return xwing_public(secret)
    if purpose == "sign":
        return composite_public(secret)
    if purpose == "token":
        return mldsa65_public(secret)
    raise ValueError("unknown purpose")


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
