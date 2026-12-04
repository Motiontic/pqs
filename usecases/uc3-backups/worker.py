"""uc3-backup: streamed, sealed backups in S3-compatible object storage (PQL stream format).

A backup is generated, sealed chunk by chunk with ``pqlock.stream`` (64 KiB chunks, index + final
flag in the nonce) and uploaded as a multipart upload: memory stays bounded whatever the size.
A restore streams the object back through ``pqlock.stream.open_iter`` into a temporary file that is
kept only if the whole stream verifies.

Object storage: the S3-compatible server in ``S3_ENDPOINT`` (in Witness, the uc3-minio service runs
a real MinIO server), with ``AWS_ACCESS_KEY_ID`` / ``AWS_SECRET_ACCESS_KEY`` and ``S3_BUCKET``.
There is no in-process fallback. /health answers 200 only once the bucket exists.

The worker's seal keyset is generated in memory at start-up. A backup can instead be sealed to a
caller's *public* seal keyset (``recipient``): that is how the scenario has Node open a
Python-sealed file without any private key leaving Node.

Routes (JSON):
    GET  /health
    POST /backups                  {"name", "size_bytes", "recipient"?: public keyset JSON}
    POST /backups/<name>/restore   {"truncate_to"?: n}  (n: read only the first n stored bytes)
    POST /backups/<name>/tamper    {"op": "truncate"|"reorder"|"swap"|"drop", "into", "other"?}
    GET  /backups/<name>/sealed    the stored (sealed) bytes, streamed
    DELETE /backups/<name>         remove a backup (the scenario cleans up after itself)
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "py"))

import boto3  # noqa: E402
from botocore.config import Config  # noqa: E402

from pqlock import keyset, stream  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402
from pqlock.errors import OpenError, PQLError  # noqa: E402

SERVICE = "uc3-backup"
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
PART_SIZE = 8 * 1024 * 1024
MAX_SIZE = 256 * 1024 * 1024
MAX_SMALL = 16 * 1024 * 1024  # tamper works in memory on backups up to this size
WIRE = stream.CHUNK_SIZE + 16

log = logging.getLogger(SERVICE)
STATE: dict = {"ready": False, "error": None}
KEYSET = keyset.create("seal")


def start_storage() -> None:
    """Connect to the S3-compatible server in S3_ENDPOINT (in Witness: the uc3-minio service, a
    real MinIO server). Credentials come from AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (Witness
    secrets). There is no in-process fallback: without S3_ENDPOINT /health stays red."""
    try:
        endpoint = os.environ.get("S3_ENDPOINT")
        if not endpoint:
            raise RuntimeError("S3_ENDPOINT is not set: uc3 needs an S3-compatible server")
        bucket = os.environ.get("S3_BUCKET", "pql-uc3-backups")
        s3 = boto3.client(
            "s3",
            endpoint_url=endpoint,
            region_name=os.environ.get("AWS_REGION", "us-east-1"),
            config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 3}),
        )
        server = ""
        for attempt in range(60):
            try:
                try:
                    r = s3.head_bucket(Bucket=bucket)
                except ClientError as e:
                    if e.response.get("Error", {}).get("Code") not in ("404", "NoSuchBucket", "NotFound"):
                        raise
                    r = s3.create_bucket(Bucket=bucket)
                server = r["ResponseMetadata"]["HTTPHeaders"].get("server", "")
                break
            except Exception:
                if attempt == 59:
                    raise
                time.sleep(1)
        mode = f"{server or 'unknown server'} at {endpoint}"
        STATE.update(s3=s3, bucket=bucket, mode=mode, ready=True)
        print(f"{SERVICE}: storage ready ({mode})", flush=True)
    except Exception as e:  # health stays red
        STATE["error"] = repr(e)
        print(f"{SERVICE}: storage failed: {e!r}", flush=True)


def _generate(size: int, digest) -> object:
    left = size
    while left > 0:
        b = os.urandom(min(1 << 20, left))
        digest.update(b)
        left -= len(b)
        yield b


def _upload(key: str, pieces) -> int:
    """Multipart upload from an iterator of byte pieces; returns the stored size."""
    s3, bucket = STATE["s3"], STATE["bucket"]
    mp = s3.create_multipart_upload(Bucket=bucket, Key=key)
    parts, buf, total, n = [], bytearray(), 0, 1
    try:
        for piece in pieces:
            buf += piece
            total += len(piece)
            while len(buf) >= PART_SIZE:
                r = s3.upload_part(Bucket=bucket, Key=key, UploadId=mp["UploadId"], PartNumber=n, Body=bytes(buf[:PART_SIZE]))
                parts.append({"PartNumber": n, "ETag": r["ETag"]})
                del buf[:PART_SIZE]
                n += 1
        if buf or not parts:
            r = s3.upload_part(Bucket=bucket, Key=key, UploadId=mp["UploadId"], PartNumber=n, Body=bytes(buf))
            parts.append({"PartNumber": n, "ETag": r["ETag"]})
        s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=mp["UploadId"], MultipartUpload={"Parts": parts})
    except BaseException:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=mp["UploadId"])
        raise
    return total


def _download(key: str, end: int | None = None):
    s3, bucket = STATE["s3"], STATE["bucket"]
    kw = {"Range": f"bytes=0-{end - 1}"} if end is not None and end > 0 else {}
    if end == 0:
        return iter(())
    body = s3.get_object(Bucket=bucket, Key=key, **kw)["Body"]
    return body.iter_chunks(WIRE)


def backup(name: str, size: int, recipient: dict | None) -> dict:
    ks = keyset.load(recipient) if recipient is not None else KEYSET
    if ks.purpose != "seal" or (recipient is not None and ks.is_private):
        raise ValueError("recipient must be a public seal keyset")
    t0 = time.monotonic()
    digest = hashlib.sha256()
    stored = _upload(name, stream.seal_iter(_generate(size, digest), ks))
    dt = time.monotonic() - t0
    full = size // stream.CHUNK_SIZE
    return {
        "name": name,
        "plaintext_bytes": size,
        "sealed_bytes": stored,
        "chunks": full + 1,
        "sha256": digest.hexdigest(),
        "sealed_to": "recipient" if recipient is not None else "worker",
        "seconds": round(dt, 3),
        "mib_per_s": round(size / (1 << 20) / dt, 1) if dt else None,
    }


def restore(name: str, truncate_to: int | None) -> tuple[int, dict]:
    """Open into a temp file; keep nothing unless the whole stream verifies."""
    t0 = time.monotonic()
    digest = hashlib.sha256()
    written = 0
    fd, tmp = tempfile.mkstemp(prefix="uc3-restore-")
    try:
        with os.fdopen(fd, "wb") as out:
            for pt in stream.open_iter(_download(name, truncate_to), KEYSET):
                out.write(pt)
                digest.update(pt)
                written += len(pt)
    except OpenError:
        return 422, {"error": "open failed", "verified_bytes_discarded": written}
    finally:
        os.unlink(tmp)  # the demo only needs the hash; a real restore would rename tmp here
    dt = time.monotonic() - t0
    return 200, {"ok": True, "plaintext_bytes": written, "sha256": digest.hexdigest(), "seconds": round(dt, 3)}


def _get_all(name: str) -> bytes:
    s3, bucket = STATE["s3"], STATE["bucket"]
    head = s3.head_object(Bucket=bucket, Key=name)
    if head["ContentLength"] > MAX_SMALL:
        raise ValueError("tamper works on backups up to 16 MiB")
    return s3.get_object(Bucket=bucket, Key=name)["Body"].read()


def tamper(name: str, op: str, into: str, other: str | None) -> dict:
    """Storage-level attacker: rearranges sealed chunks without any key."""
    data = _get_all(name)
    head, body = data[: stream.HEADER_LEN], data[stream.HEADER_LEN :]
    chunks = [body[i : i + WIRE] for i in range(0, len(body), WIRE)]
    if len(chunks) < 3:
        raise ValueError("backup too small to tamper")
    if op == "truncate":  # cut at a chunk boundary: the final chunk is gone
        out = head + b"".join(chunks[:-1])
    elif op == "truncate_mid":
        out = data[: len(data) - 1000]
    elif op == "reorder":
        chunks[0], chunks[1] = chunks[1], chunks[0]
        out = head + b"".join(chunks)
    elif op == "drop":
        out = head + b"".join(chunks[:1] + chunks[2:])
    elif op == "swap":  # chunk 1 replaced by chunk 1 of another backup
        if not other:
            raise ValueError("swap needs other")
        o = _get_all(other)
        ochunk = o[stream.HEADER_LEN + WIRE : stream.HEADER_LEN + 2 * WIRE]
        out = head + chunks[0] + ochunk + b"".join(chunks[2:])
    else:
        raise ValueError("op must be truncate, truncate_mid, reorder, drop or swap")
    STATE["s3"].put_object(Bucket=STATE["bucket"], Key=into, Body=out)
    return {"ok": True, "op": op, "into": into, "stored_bytes": len(out)}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, body: dict) -> None:
        data = (json.dumps(body) + "\n").encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("cache-control", "no-store")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict:
        n = int(self.headers.get("content-length") or 0)
        if n > 1 << 20:
            raise ValueError("body too large")
        obj = json.loads(self.rfile.read(n) or b"{}")
        if not isinstance(obj, dict):
            raise ValueError("body must be an object")
        return obj

    def _name(self, s: object) -> str:
        if not isinstance(s, str) or not NAME_RE.match(s):
            raise ValueError("bad name")
        return s

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            if STATE["ready"]:
                return self._send(200, {"ok": True, "service": SERVICE, "storage": STATE["mode"], "kid": KEYSET.primary.kid_hex})
            return self._send(503, {"ok": False, "service": SERVICE, "storage": "failed" if STATE["error"] else "starting"})
        m = re.fullmatch(r"/backups/([^/]+)/sealed", self.path)
        if m and STATE["ready"]:
            try:
                name = self._name(m.group(1))
                size = STATE["s3"].head_object(Bucket=STATE["bucket"], Key=name)["ContentLength"]
            except Exception:
                return self._send(404, {"error": "no such backup"})
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            self.send_header("content-length", str(size))
            self.end_headers()
            for piece in _download(name):
                self.wfile.write(piece)
            return None
        return self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not STATE["ready"]:
            return self._send(503, {"error": "storage not ready"})
        try:
            body = self._body()
            if self.path == "/backups":
                size = body.get("size_bytes")
                if not isinstance(size, int) or not 0 <= size <= MAX_SIZE:
                    raise ValueError("size_bytes must be 0..256 MiB")
                recipient = body.get("recipient")
                if recipient is not None and not isinstance(recipient, dict):
                    raise ValueError("recipient must be a keyset object")
                return self._send(201, backup(self._name(body.get("name")), size, recipient))
            m = re.fullmatch(r"/backups/([^/]+)/(restore|tamper)", self.path)
            if m:
                name = self._name(m.group(1))
                if m.group(2) == "restore":
                    t = body.get("truncate_to")
                    if t is not None and (not isinstance(t, int) or t < 0):
                        raise ValueError("truncate_to must be a non-negative integer")
                    code, res = restore(name, t)
                    return self._send(code, res)
                other = body.get("other")
                return self._send(200, tamper(name, str(body.get("op")), self._name(body.get("into")), self._name(other) if other else None))
            return self._send(404, {"error": "not found"})
        except ClientError:
            return self._send(404, {"error": "no such backup"})
        except (ValueError, KeyError, PQLError, json.JSONDecodeError) as e:
            return self._send(400, {"error": str(e)[:200]})
        except Exception as e:
            log.exception("request failed")
            return self._send(500, {"error": type(e).__name__})

    def do_DELETE(self) -> None:  # noqa: N802
        m = re.fullmatch(r"/backups/([^/]+)", self.path)
        if not STATE["ready"] or not m:
            return self._send(404, {"error": "not found"})
        try:
            STATE["s3"].delete_object(Bucket=STATE["bucket"], Key=self._name(m.group(1)))
        except (ValueError, ClientError):
            return self._send(400, {"error": "bad name"})
        return self._send(200, {"ok": True})

    def log_message(self, fmt: str, *args: object) -> None:
        pass


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    port = int(os.environ.get("PORT") or 8301)
    threading.Thread(target=start_storage, daemon=True).start()
    print(f"{SERVICE} listening on :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
