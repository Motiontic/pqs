"""Conformance matrix driver for the Python SDK (conformance/matrix.mjs runs it).

    PYTHONPATH=packages/py python3 conformance/drivers/py.py produce JOB.json
    PYTHONPATH=packages/py python3 conformance/drivers/py.py consume JOB.json
    PYTHONPATH=packages/py python3 conformance/drivers/py.py issue JOB.json
    PYTHONPATH=packages/py python3 conformance/drivers/py.py batch CONFIG.json  (JSON lines on stdin)

The JSON job/result protocol is documented in conformance/README.md. The driver only calls the
public SDK surface; it never judges results (the orchestrator does).
"""

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from pqlock import keyset, seal, sign, tokens
from pqlock.errors import KeysetError, OpenError, VerifyError


def write_secret(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def produce(job: dict) -> None:
    ks = job["keysets"]
    suite = job.get("suite", "PQL-DEFAULT")  # PQL-DEFAULT | PQL-HIGH | PQL-CNSA; absent = PQL-DEFAULT
    seal_ks = keyset.create("seal", suite=suite)
    sign_ks = keyset.create("sign", suite=suite)
    write_secret(ks["seal_private"], keyset.dump(seal_ks, secret=True))
    Path(ks["seal_public"]).write_text(keyset.dump(keyset.public(seal_ks)), encoding="utf-8")
    write_secret(ks["sign_private"], keyset.dump(sign_ks, secret=True))
    Path(ks["sign_public"]).write_text(keyset.dump(keyset.public(sign_ks)), encoding="utf-8")
    # Seal with the public (encrypt-only) keyset as reloaded from its file, like a real sender.
    seal_pub = keyset.load(Path(ks["seal_public"]).read_bytes())
    for c in job["seal"]:
        env = seal.seal(Path(c["input"]).read_bytes(), seal_pub)
        Path(c["out_bin"]).write_bytes(env)
        Path(c["out_text"]).write_text(seal.to_text(env), encoding="utf-8")
    sign_priv = keyset.load(Path(ks["sign_private"]).read_bytes())
    for c in job["sign"]:
        sig = sign.sign(Path(c["input"]).read_bytes(), sign_priv)
        Path(c["out_bin"]).write_bytes(sig)
        Path(c["out_text"]).write_text(sign.to_text(sig), encoding="utf-8")


def _raw(path: str, text: bool):
    data = Path(path).read_bytes()
    return data.decode("utf-8") if text else data


def consume(job: dict) -> None:
    ks = job["keysets"]
    seal_priv = keyset.load(Path(ks["seal_private"]).read_bytes())
    sign_pub = keyset.load(Path(ks["sign_public"]).read_bytes())
    opened = []
    for t in job["open"]:
        try:
            pt = seal.open(_raw(t["envelope"], t["text"]), seal_priv)
            opened.append({"ok": True, "plaintext": base64.b64encode(pt).decode("ascii")})
        except Exception as e:  # noqa: BLE001 - every failure is reported, the orchestrator judges
            opened.append({"ok": False, "error": type(e).__name__})
    verified = []
    for t in job["verify"]:
        try:
            sign.verify(Path(t["message"]).read_bytes(), _raw(t["signature"], t["text"]), sign_pub)
            verified.append({"ok": True})
        except Exception as e:  # noqa: BLE001
            verified.append({"ok": False, "error": type(e).__name__})
    Path(job["results"]).write_text(json.dumps({"open": opened, "verify": verified}), encoding="utf-8")


def issue(job: dict) -> None:
    """Differential fuzzer setup (conformance/diff.mjs): a token keyset and one token per claims set."""
    ks = job["keysets"]
    tok = keyset.create("token")
    write_secret(ks["token_private"], keyset.dump(tok, secret=True))
    Path(ks["token_public"]).write_text(keyset.dump(keyset.public(tok)), encoding="utf-8")
    priv = keyset.load(Path(ks["token_private"]).read_bytes())
    for t in job["tokens"]:
        Path(t["out"]).write_text(tokens.issue(t["claims"], priv, now=job["now"]), encoding="utf-8")


# Batch mode (conformance/diff.mjs; protocol in conformance/README.md): one JSON request per stdin
# line, one JSON result per stdout line, in order. The driver reports; the orchestrator judges.
_EXPECTED = {
    "open": (OpenError, "open-error"),
    "verify": (VerifyError, "verify-error"),
    "check": (VerifyError, "verify-error"),
    "load": (KeysetError, "keyset-error"),
}


def canon(v: object) -> str:
    """Canonical JSON: sorted keys (code point order), no spaces, non-ASCII and controls as \\uXXXX."""
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _sha(b: bytes | str) -> str:
    return hashlib.sha256(b.encode("utf-8") if isinstance(b, str) else b).hexdigest()


def batch(cfg: dict) -> None:
    def load(p):
        return keyset.load(Path(p).read_bytes()) if p else None

    ks = {s: {"seal": load(f.get("seal")), "sign": load(f.get("sign"))} for s, f in cfg["keysets"].items()}
    tok = load(cfg.get("token"))

    def need(x):
        if x is None:
            raise LookupError("driver: no keyset for this input")
        return x

    out = sys.stdout
    for line in sys.stdin:
        if not line.strip():
            continue
        q = json.loads(line)
        op = q["op"]
        data = base64.b64decode(q["data"])
        try:
            if op == "open":
                h = _sha(seal.open(data.decode("utf-8") if q["text"] else data, need(ks.get(q["suite"], {}).get("seal"))))
            elif op == "verify":
                raw = data.decode("utf-8") if q["text"] else data
                sign.verify(base64.b64decode(q.get("msg", "")), raw, need(ks.get(q["suite"], {}).get("sign")))
                h = ""
            elif op == "check":
                claims = tokens.check(data.decode("utf-8"), need(tok), iss=cfg["iss"], aud=cfg["aud"], now=cfg["now"])
                h = _sha(canon(claims))
            elif op == "load":
                k = keyset.load(data)
                # created as YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ, so the SDKs must agree on the instant.
                def created(c):
                    s, _, f = c[:-1].partition(".")
                    return f"{s}.{f.ljust(9, '0')}Z"

                keys = [{"kid": x.kid.hex(), "suite": x.suite, "status": x.status, "created": created(x.created),
                         "secret": x.secret is not None} for x in k.keys]
                h = _sha(canon({"purpose": k.purpose, "keys": keys}))
            else:
                raise LookupError(f"driver: unknown op {op}")
            res = {"r": "accept", "h": h}
        except Exception as e:  # noqa: BLE001 - every failure is reported, the orchestrator judges
            want, name = _EXPECTED.get(op, (None, ""))
            ok = want is not None and type(e) is want
            res = {"r": "reject", "e": name if ok else "other", "cls": type(e).__name__, "msg": "" if ok else str(e)[:200]}
        out.write(json.dumps(res) + "\n")
        out.flush()


def main() -> int:
    cmds = {"produce": produce, "consume": consume, "issue": issue, "batch": batch}
    if len(sys.argv) != 3 or sys.argv[1] not in cmds:
        print("usage: py.py produce|consume|issue|batch JOB.json", file=sys.stderr)
        return 2
    job = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    cmds[sys.argv[1]](job)
    return 0


if __name__ == "__main__":
    sys.exit(main())
