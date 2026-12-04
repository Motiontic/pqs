"""NIST ACVP vectors (FIPS 203 ML-KEM, FIPS 204 ML-DSA) through pyca/cryptography, the Python engine
PQS wraps. Vendored subset: timing/acvp/acvp-subset.json (source URL inside).

    python3 -m unittest discover -s timing/acvp -p 'test_*.py'

Engine coverage (gaps in timing/acvp/README.md):
  ML-KEM keyGen (d || z -> ek)            yes (from_seed_bytes)
  ML-KEM encapsulationKeyCheck            yes (from_public_bytes accepts / rejects)
  ML-KEM decapsulation (expanded dk)      no: cryptography imports seeds only (gap)
  ML-KEM encapsulation (ek, m -> c, k)    no derandomized encapsulate; round trip instead: engine
                                          encapsulates to the ACVP keyGen ek, the key from d || z
                                          decapsulates
  ML-DSA keyGen (seed -> pk)              yes
  ML-DSA sigVer, external / pure, context yes
"""

import json
import os
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "acvp-subset.json"), encoding="utf-8") as f:
    A = json.load(f)

KEM = {
    "ML-KEM-768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
    "ML-KEM-1024": (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey),
}
DSA = {
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}
H = bytes.fromhex


class ACVP(unittest.TestCase):
    def test_mlkem_keygen(self):
        for t in A["mlkem_keygen"]:
            sk = KEM[t["set"]][0].from_seed_bytes(H(t["d"] + t["z"]))
            self.assertEqual(sk.public_key().public_bytes_raw().hex(), t["ek"].lower(), f"{t['set']} tc{t['tcId']}")

    def test_mlkem_encapsulation_key_check(self):
        for t in A["mlkem_ek_check"]:
            try:
                KEM[t["set"]][1].from_public_bytes(H(t["ek"]))
                ok = True
            except ValueError:
                ok = False
            self.assertEqual(ok, t["testPassed"], f"{t['set']} tc{t['tcId']} ({t['reason']})")

    def test_mlkem_encaps_round_trip_to_acvp_keys(self):
        for t in A["mlkem_keygen"]:
            sk = KEM[t["set"]][0].from_seed_bytes(H(t["d"] + t["z"]))
            ss, ct = KEM[t["set"]][1].from_public_bytes(H(t["ek"])).encapsulate()
            self.assertEqual(sk.decapsulate(ct), ss, f"{t['set']} tc{t['tcId']}")

    def test_mldsa_keygen(self):
        for t in A["mldsa_keygen"]:
            sk = DSA[t["set"]][0].from_seed_bytes(H(t["seed"]))
            self.assertEqual(sk.public_key().public_bytes_raw().hex(), t["pk"].lower(), f"{t['set']} tc{t['tcId']}")

    def test_mldsa_sigver(self):
        for t in A["mldsa_sigver"]:
            pk = DSA[t["set"]][1].from_public_bytes(H(t["pk"]))
            try:
                pk.verify(H(t["signature"]), H(t["message"]), H(t["context"]))
                ok = True
            except InvalidSignature:
                ok = False
            self.assertEqual(ok, t["testPassed"], f"{t['set']} tc{t['tcId']} ({t['reason']})")


if __name__ == "__main__":
    unittest.main()
