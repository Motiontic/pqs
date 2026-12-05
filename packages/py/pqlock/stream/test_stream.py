import io
import os
import unittest

from pqlock import keyset, rotate, stream
from pqlock.errors import OpenError

C = stream.CHUNK_SIZE
H = stream.HEADER_LEN
W = C + 16


def seal(pt: bytes, ks) -> bytes:
    out = io.BytesIO()
    stream.seal_stream(io.BytesIO(pt), out, ks)
    return out.getvalue()


def open_(s: bytes, ks) -> bytes:
    out = io.BytesIO()
    stream.open_stream(io.BytesIO(s), out, ks)
    return out.getvalue()


def chunks(s: bytes) -> list[bytes]:
    body = s[H:]
    out = []
    while len(body) > W:
        out.append(body[:W])
        body = body[W:]
    return out + [body]


class StreamTest(unittest.TestCase):
    def setUp(self) -> None:
        self.ks = keyset.create("seal")

    def test_sizes(self) -> None:
        for n in (0, 1, C - 1, C, C + 1, 3 * C, 3 * C + 77):
            pt = os.urandom(n)
            s = seal(pt, keyset.public(self.ks))
            full = n // C
            self.assertEqual(len(s), H + full * W + (n - full * C) + 16, n)
            self.assertEqual(open_(s, self.ks), pt)

    def test_iter_small_pieces(self) -> None:
        pt = os.urandom(2 * C + 5)
        pieces = [pt[i : i + 1000] for i in range(0, len(pt), 1000)]
        s = b"".join(stream.seal_iter(pieces, self.ks))
        tiny = [s[i : i + 777] for i in range(0, len(s), 777)]
        self.assertEqual(b"".join(stream.open_iter(tiny, self.ks)), pt)

    def test_attacks(self) -> None:
        pt = os.urandom(3 * C + 100)
        s = seal(pt, self.ks)
        head, cs = s[:H], chunks(s)
        self.assertEqual(len(cs), 4)
        other = seal(pt, self.ks)
        ocs = chunks(other)

        def flip(b: bytes, i: int) -> bytes:
            x = bytearray(b)
            x[i] ^= 1
            return bytes(x)

        cases = {
            "truncate mid-chunk": s[:-50],
            "truncate at boundary": head + b"".join(cs[:3]),
            "drop middle": head + cs[0] + cs[2] + cs[3],
            "reorder": head + cs[1] + cs[0] + cs[2] + cs[3],
            "duplicate": head + cs[0] + cs[0] + cs[1] + cs[2] + cs[3],
            "swap from other stream": head + cs[0] + ocs[1] + cs[2] + cs[3],
            "other header": other[:H] + b"".join(cs),
            "trailing byte": s + b"\x00",
            "empty": b"",
            "header only": head,
            "flip chunk": flip(s, H + 10),
            "flip tag": flip(s, len(s) - 1),
            "flip header": flip(s, 8),
            "final first": head + cs[3],
        }
        for name, bad in cases.items():
            with self.subTest(name), self.assertRaises(OpenError):
                open_(bad, self.ks)
        s2 = seal(bytes(2 * C), self.ks)
        with self.assertRaises(OpenError):
            open_(s2[:-16], self.ks)
        with self.assertRaises(OpenError):
            open_(s, keyset.public(self.ks))

    def test_rotation_rewraps_header_only(self) -> None:
        pt = os.urandom(C + 3)
        s = seal(pt, self.ks)
        old = self.ks.primary.kid
        ks = keyset.add(self.ks)
        ks = keyset.promote(ks, ks.keys[-1].kid)
        rec, changed = rotate.rewrap(s[:H], ks)
        self.assertTrue(changed)
        dropped = keyset.Keyset(ks.purpose, tuple(k for k in ks.keys if k.kid != old))
        self.assertEqual(open_(rec + s[H:], dropped), pt)


class CallerIteratorLogs(unittest.TestCase):
    def test_iterator_failure_logs_only_the_type(self) -> None:
        def broken():
            yield b"PQLS"
            raise OSError("s3://AKIA-secret@bucket/key")

        ks = keyset.create("seal")
        with self.assertLogs("pqlock", "DEBUG") as logs, self.assertRaises(OpenError):
            list(stream.open_iter(broken(), ks))
        self.assertEqual(logs.output, ["DEBUG:pqlock:pql: open stream failed: OSError"])


if __name__ == "__main__":
    unittest.main()
