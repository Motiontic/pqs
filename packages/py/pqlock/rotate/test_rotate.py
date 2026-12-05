import unittest

from pqlock import keyset, rotate
from pqlock.errors import KeysetError, OpenError


class RotateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.ks = keyset.create("seal")

    def test_record_round_trip_and_failures(self) -> None:
        rec, dk, rid = rotate.new_data_key(keyset.public(self.ks), rotate.KIND_BATCH)
        self.assertEqual(len(rec), rotate.RECORD_LEN)
        self.assertEqual(rotate.open_data_key(rec, self.ks, rotate.KIND_BATCH), (dk, rid))
        self.assertEqual(rotate.record_id(rec), rid)
        self.assertEqual(rotate.record_kid(rec), self.ks.primary.kid_hex)
        with self.assertRaises(OpenError):
            rotate.open_data_key(rec, self.ks, rotate.KIND_STREAM)
        with self.assertRaises(OpenError):
            rotate.open_data_key(rec, keyset.public(self.ks), rotate.KIND_BATCH)
        with self.assertRaises(OpenError):
            rotate.open_data_key(rec[:-1], self.ks, rotate.KIND_BATCH)
        for i in (0, 4, 5, 6, 21, 22, 40, 1200, len(rec) - 1):
            bad = bytearray(rec)
            bad[i] ^= 1
            with self.assertRaises(OpenError):
                rotate.open_data_key(bytes(bad), self.ks, bad[5])
        with self.assertRaises(KeysetError):
            rotate.new_data_key(self.ks, 9)

    def test_records_need_default_primary(self) -> None:
        rec, _, _ = rotate.new_data_key(self.ks, rotate.KIND_BATCH)
        ks = keyset.add(self.ks, suite="PQL-HIGH")
        ks = keyset.promote(ks, ks.keys[-1].kid)
        with self.assertRaises(KeysetError):
            rotate.new_data_key(ks, rotate.KIND_BATCH)
        with self.assertRaises(KeysetError):
            rotate.rewrap(rec, ks)
        # Records under the old PQL-DEFAULT key still open.
        rotate.open_data_key(rec, ks, rotate.KIND_BATCH)

    def test_rewrap(self) -> None:
        old = self.ks.primary.kid
        rec, dk, rid = rotate.new_data_key(self.ks, rotate.KIND_STREAM)
        self.assertEqual(rotate.rewrap(rec, self.ks), (rec, False))
        ks = keyset.add(self.ks)
        ks = keyset.promote(ks, ks.keys[-1].kid)
        out, changed = rotate.rewrap(rec, ks)
        self.assertTrue(changed)
        self.assertEqual(rotate.record_kid(out), ks.primary.kid_hex)
        self.assertEqual(out[: rotate.PREFIX_LEN], rec[: rotate.PREFIX_LEN])
        dropped = keyset.Keyset(ks.purpose, tuple(k for k in ks.keys if k.kid != old))
        self.assertEqual(rotate.open_data_key(out, dropped, rotate.KIND_STREAM), (dk, rid))
        with self.assertRaises(OpenError):
            rotate.open_data_key(rec, dropped, rotate.KIND_STREAM)
        with self.assertRaises(OpenError):
            rotate.rewrap(rec, dropped)
        rec2, _, _ = rotate.new_data_key(ks, rotate.KIND_STREAM)
        with self.assertRaises(OpenError):
            rotate.open_data_key(rec[: rotate.PREFIX_LEN] + rec2[rotate.PREFIX_LEN :], ks, rotate.KIND_STREAM)

    def test_rewrap_all(self) -> None:
        recs = [rotate.new_data_key(self.ks, rotate.KIND_BATCH)[0] for _ in range(4)] + [b"junk"]
        ks = keyset.add(self.ks)
        ks = keyset.promote(ks, ks.keys[-1].kid)
        stored = []
        st = rotate.rewrap_all(recs, ks, lambda old, new: stored.append(new))
        self.assertEqual((st.seen, st.rewrapped, st.failed), (5, 4, 1))
        self.assertTrue(all(rotate.record_kid(r) == ks.primary.kid_hex for r in stored))


class StoreLogs(unittest.TestCase):
    def test_store_failure_logs_only_the_type(self) -> None:
        ks = keyset.create("seal")
        rec = rotate.new_data_key(ks, rotate.KIND_BATCH)[0]
        ks = keyset.add(ks)
        ks = keyset.promote(ks, ks.keys[-1].kid)

        def store(old, new):
            raise RuntimeError("postgres://app:s3cret@db failed")

        with self.assertLogs("pqlock", "DEBUG") as logs:
            st = rotate.rewrap_all([rec], ks, store)
        self.assertEqual((st.seen, st.rewrapped, st.failed), (1, 0, 1))
        self.assertEqual(logs.output, ["DEBUG:pqlock:pql: rewrap_all: RuntimeError"])


if __name__ == "__main__":
    unittest.main()
