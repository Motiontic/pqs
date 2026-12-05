"""pqlock.audit unit tests (packages/go/audit/FORMAT.md)."""

import hashlib
import json
import unittest

from pqlock import audit, keyset
from pqlock.errors import KeysetError, PQLError, VerifyError

NOW = 1_800_000_000_000


class Calls(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ks = keyset.create("sign")
        cls.pub = keyset.public(cls.ks)
        cls.other = keyset.create("sign")

    def keys_for(self, agent: str):
        return self.pub if agent == "agent-1" else None

    def reason(self, call, now=NOW, replay=None) -> str:
        try:
            audit.verify_call(call, self.keys_for, now_ms=now, replay=replay if replay is not None else audit.ReplayCache())
            return "accepted"
        except audit.CallError as e:
            self.assertIsInstance(e, VerifyError)
            return e.reason

    def test_roundtrip_and_replay(self) -> None:
        c = audit.sign_call(self.ks, "agent-1", "add", {"a": 1, "b": 2}, now_ms=NOW)
        self.assertEqual(c["args"], '{"a":1,"b":2}')
        self.assertEqual(c["args_sha256"], hashlib.sha256(c["args"].encode()).hexdigest())
        replay = audit.ReplayCache()
        got = audit.verify_call(json.dumps(c), self.keys_for, now_ms=NOW, replay=replay)
        self.assertEqual(got, c)
        self.assertEqual(self.reason(c, replay=replay), "replay")

    def test_refusals(self) -> None:
        c = audit.sign_call(self.ks, "agent-1", "add", '{"a":1}', now_ms=NOW)
        args = '{"a":9}'
        no_sig = {k: v for k, v in c.items() if k != "sig"}
        cases = {
            "edited args": ({**c, "args": '{"a":2}'}, "args"),
            "edited args and hash": ({**c, "args": args, "args_sha256": hashlib.sha256(args.encode()).hexdigest()}, "signature"),
            "edited tool": ({**c, "tool": "delete"}, "signature"),
            "edited ts": ({**c, "ts": c["ts"] + 1}, "signature"),
            "unknown agent": ({**c, "agent": "agent-2"}, "agent"),
            "forged": (audit.sign_call(self.other, "agent-1", "add", "{}", now_ms=NOW), "signature"),
            "unsigned": (no_sig, "malformed"),
            "garbage sig": ({**c, "sig": "pqlg.AAAA"}, "signature"),
            "ts bool": ({**c, "ts": True}, "malformed"),
            "ts float": ({**c, "ts": float(c["ts"])}, "malformed"),
            "extra": ({**c, "x": 1}, "malformed"),
            "newline": ({**c, "tool": "a\nb"}, "malformed"),
            "lone surrogate args": ({**c, "args": "\ud800"}, "malformed"),
            "ts 1.8e12 text": (json.dumps(c).replace(f'"ts": {c["ts"]}', '"ts": 1.8e12'), "malformed"),
            "ts -0 text": (json.dumps({**c, "ts": 0}).replace('"ts": 0', '"ts": -0'), "malformed"),
            "not json": ("{", "malformed"),
            "list": ([], "malformed"),
        }
        for name, (call, want) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.reason(call), want)
        self.assertEqual(self.reason(c, now=NOW + 121_000), "stale")
        self.assertEqual(self.reason(c, now=NOW - 121_000), "stale")
        self.assertEqual(self.reason(c, now=NOW + 119_000), "accepted")

    def test_refused_call_not_cached(self) -> None:
        c = audit.sign_call(self.ks, "agent-1", "echo", '"x"', now_ms=NOW)
        r = audit.ReplayCache()
        self.assertEqual(self.reason({**c, "args": '"y"'}, replay=r), "args")
        self.assertEqual(len(r), 0)
        self.assertEqual(self.reason(c, replay=r), "accepted")
        later = NOW + 600_000
        self.assertEqual(self.reason(audit.sign_call(self.ks, "agent-1", "echo", "1", now_ms=later), now=later, replay=r), "accepted")
        self.assertEqual(len(r), 1)

    def test_replay_cache_required(self) -> None:
        c = audit.sign_call(self.ks, "agent-1", "add", "{}", now_ms=NOW)
        with self.assertRaises(TypeError):
            audit.verify_call(c, self.keys_for, now_ms=NOW)  # type: ignore[call-arg]
        for bad in (None, set(), object()):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                audit.verify_call(c, self.keys_for, now_ms=NOW, replay=bad)  # type: ignore[arg-type]

    def test_sign_call_input(self) -> None:
        for agent, tool, args in (("a b", "t", "{}"), ("a", "", "{}"), ("a", "t", "x" * 65537), ("a", "t", "\ud800")):
            with self.assertRaises(PQLError):
                audit.sign_call(self.ks, agent, tool, args)
        with self.assertRaises(KeysetError):
            audit.sign_call(keyset.create("seal"), "a", "t", "{}")
        with self.assertRaises(KeysetError):
            audit.sign_call(self.pub, "a", "t", "{}")


class Log(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ks = keyset.create("sign")
        cls.pub = keyset.public(cls.ks)
        log = audit.AuditLog(cls.ks)
        for i in range(5):
            log.append({"i": i, "decision": "refused" if i % 2 else "accepted"}, now_ms=NOW + i)
        cls.log = log
        cls.lines = log.text().rstrip("\n").split("\n")

    def join(self, lines) -> str:
        return "\n".join(lines) + "\n"

    def edit(self, i, f) -> str:
        ls = list(self.lines)
        e = json.loads(ls[i])
        f(e)
        ls[i] = json.dumps(e)
        return self.join(ls)

    def test_verifies(self) -> None:
        r = audit.verify(self.log.text(), self.pub, length=5, head=self.log.head)
        self.assertEqual(r, audit.VerifyResult(True, 5, self.log.head, -1))
        self.assertTrue(audit.verify(self.log.text().encode(), self.pub, unanchored=True).ok)
        self.assertEqual(audit.verify("", self.pub, unanchored=True), audit.VerifyResult(True, 0, audit.ZERO_HASH, -1))
        self.assertTrue(audit.verify("", self.pub, length=0, head=audit.ZERO_HASH).ok)
        more = audit.append(self.log.text(), "tail", self.ks)
        self.assertEqual(audit.verify(more, self.pub, unanchored=True).entries, 6)
        self.assertEqual(audit.verify(audit.append("", "first", self.ks), self.pub, unanchored=True).entries, 1)

    def test_anchor_required(self) -> None:
        # Fails closed: no anchor is an error, not a log that silently verifies when cut short.
        text = self.log.text()
        for kwargs in (
            {},
            {"length": 5},
            {"head": self.log.head},
            {"length": None, "head": None},
            {"length": -1, "head": self.log.head},
            {"length": True, "head": self.log.head},
            {"length": 5, "head": "AB" * 32},
            {"length": 5, "head": "ab"},
            {"length": 5, "head": self.log.head, "unanchored": True},
            {"head": self.log.head, "unanchored": True},
            {"length": 0, "unanchored": True},
        ):
            with self.subTest(kwargs), self.assertRaises(PQLError):
                audit.verify(text, self.pub, **kwargs)
        with self.assertRaises(TypeError):
            audit.verify(text, self.pub, unanchored=1)
        r = audit.verify(text, self.pub, length=0, head=audit.ZERO_HASH)  # an anchor of the empty log
        self.assertEqual((r.ok, r.reason), (False, "length"))

    def test_first_bad_entry(self) -> None:
        def rehash(e):
            e["event"] = "x"
            e["hash"] = hashlib.sha256(audit.entry_message(e["seq"], e["ts"], e["prev"], "x")).hexdigest()

        anchor = {"length": 5, "head": self.log.head}
        cases = {
            "edited event": (self.edit(2, lambda e: e.update(event='{"i":2,"decision":"refused"}')), anchor, 2, "hash"),
            "edited, rehashed": (self.edit(2, rehash), anchor, 2, "signature"),
            "ts backwards": (self.edit(3, lambda e: e.update(ts=1)), anchor, 3, "ts"),
            "bad prev": (self.edit(1, lambda e: e.update(prev=audit.ZERO_HASH)), anchor, 1, "chain"),
            "bad seq": (self.edit(4, lambda e: e.update(seq=9)), anchor, 4, "seq"),
            "extra": (self.edit(0, lambda e: e.update(x=1)), anchor, 0, "malformed"),
            "seq 1.0": (self.join([ln.replace('"seq":1,', '"seq":1.0,') for ln in self.lines]), anchor, 1, "malformed"),
            "deleted": (self.join(self.lines[:1] + self.lines[2:]), anchor, 1, "seq"),
            "swapped": (self.join([self.lines[0], self.lines[2], self.lines[1], *self.lines[3:]]), anchor, 1, "seq"),
            "blank line": (self.lines[0] + "\n\n" + self.join(self.lines[1:]), anchor, 1, "malformed"),
            "truncated, length": (self.join(self.lines[:3]), anchor, 3, "length"),
            "truncated, head": (self.join(self.lines[:3]), {"length": 3, "head": "ab" * 32}, 2, "head"),
            "unanchored edit": (self.edit(2, rehash), {"unanchored": True}, 2, "signature"),
            "bad utf-8": (b"\xff", anchor, 0, "malformed"),
        }
        for name, (text, anchor, first_bad, reason) in cases.items():
            with self.subTest(name):
                r = audit.verify(text, self.pub, **anchor)
                self.assertFalse(r.ok)
                self.assertEqual((r.first_bad, r.reason), (first_bad, reason))
        # Only an explicit unanchored=True lets a cut-short log verify.
        self.assertTrue(audit.verify(self.join(self.lines[:3]), self.pub, unanchored=True).ok)
        r = audit.verify(self.log.text(), keyset.public(keyset.create("sign")), length=5, head=self.log.head)
        self.assertEqual((r.ok, r.first_bad, r.reason), (False, 0, "signature"))
        with self.assertRaises(KeysetError):
            audit.verify(self.log.text(), keyset.create("seal"), unanchored=True)


if __name__ == "__main__":
    unittest.main()
