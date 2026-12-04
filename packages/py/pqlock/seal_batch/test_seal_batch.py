import unittest

from pqlock import keyset, rotate, seal_batch
from pqlock.errors import KeysetError, OpenError


class SealBatchTest(unittest.TestCase):
    def setUp(self) -> None:
        self.ks = keyset.create("seal")

    def test_round_trip(self) -> None:
        items = [(("customers", "email", str(i)), f"user{i}@example.test".encode()) for i in range(40)]
        items.append((("t", "c", "empty"), b""))
        rec, fields = seal_batch.seal_batch(items, keyset.public(self.ks))
        self.assertEqual(len(rec), rotate.RECORD_LEN)
        for (_, pt), f in zip(items, fields):
            self.assertEqual(len(f), len(pt) + seal_batch.FIELD_OVERHEAD)
        out = seal_batch.open_batch(rec, [c for c, _ in items], fields, self.ks)
        self.assertEqual(out, [p for _, p in items])

    def test_context_binding(self) -> None:
        s = seal_batch.Sealer(self.ks)
        ctx = ("customers", "email", "1")
        f = s.seal(ctx, b"alice@example.test")
        o = seal_batch.Opener(s.record, self.ks)
        self.assertEqual(o.open(ctx, f), b"alice@example.test")
        for other in [
            ("customers", "email", "2"),
            ("customers", "name", "1"),
            ("accounts", "email", "1"),
            ("customers", "emai", "l1"),
        ]:
            with self.assertRaises(OpenError):
                o.open(other, f)
        for i in range(len(f)):
            bad = bytearray(f)
            bad[i] ^= 0x80
            with self.assertRaises(OpenError):
                o.open(ctx, bytes(bad))
        for n in (0, 1, 13, 28, len(f) - 1):
            with self.assertRaises(OpenError):
                o.open(ctx, f[:n])
        o2 = seal_batch.Opener(seal_batch.Sealer(self.ks).record, self.ks)
        with self.assertRaises(OpenError):
            o2.open(ctx, f)
        srec, _, _ = rotate.new_data_key(self.ks, rotate.KIND_STREAM)
        with self.assertRaises(OpenError):
            seal_batch.Opener(srec, self.ks)

    def test_all_or_nothing(self) -> None:
        a, b = ("t", "c", "1"), ("t", "c", "2")
        rec, fields = seal_batch.seal_batch([(a, b"one"), (b, b"two")], self.ks)
        with self.assertRaises(OpenError):
            seal_batch.open_batch(rec, [a, a], fields, self.ks)
        with self.assertRaises(OpenError):
            seal_batch.open_batch(rec, [a], fields, self.ks)

    def test_rotation(self) -> None:
        ctx = ("t", "c", "r")
        rec, fields = seal_batch.seal_batch([(ctx, b"v")], self.ks)
        ks = keyset.add(self.ks)
        ks = keyset.promote(ks, ks.keys[-1].kid)
        rec2, changed = rotate.rewrap(rec, ks)
        self.assertTrue(changed)
        self.assertEqual(seal_batch.open_batch(rec2, [ctx], fields, ks), [b"v"])

    def test_long_context(self) -> None:
        with self.assertRaises(KeysetError):
            seal_batch.Sealer(self.ks).seal(("t", "c", "x" * 70000), b"")


if __name__ == "__main__":
    unittest.main()
