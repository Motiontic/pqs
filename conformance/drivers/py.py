"""Conformance matrix driver for the Python SDK (conformance/matrix.mjs runs it).

    PYTHONPATH=packages/py python3 conformance/drivers/py.py produce JOB.json
    PYTHONPATH=packages/py python3 conformance/drivers/py.py consume JOB.json

The JSON job/result protocol is documented in conformance/README.md. The driver only calls the
public SDK surface; it never judges results (the orchestrator does).
"""

import base64
import json
import os
import sys
from pathlib import Path

from pqlock import keyset, seal, sign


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


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("produce", "consume"):
        print("usage: py.py produce|consume JOB.json", file=sys.stderr)
        return 2
    job = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    (produce if sys.argv[1] == "produce" else consume)(job)
    return 0


if __name__ == "__main__":
    sys.exit(main())
