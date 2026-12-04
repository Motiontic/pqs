#!/usr/bin/env python3
"""Fetch the real servers the use cases run against inside a Witness deployment.

- PostgreSQL (uc2): PostgreSQL server binaries as repackaged by zonky (io.zonky.test.postgres
  embedded-postgres-binaries) on Maven Central. These are not PGDG builds, and the pinned SHA-256
  per platform was taken from Maven Central's own .sha256 when the pin was added, so it protects
  against later changes, not against a bad first publish. Checked before anything is unpacked.
  Unpacked to .toolchain/infra/postgres/{bin,lib,share}.
- MinIO (uc3): MinIO no longer publishes community binaries (dl.min.io answers 410), so it is
  built from source with the pinned Go toolchain at the commit of a pinned release tag;
  `go install` checks every module against go.sum / sum.golang.org. Installed to
  .toolchain/infra/minio.

Both are cached: a stamp file records what was installed, and nothing is fetched again while it
matches. Set PQL_SKIP_INFRA=1 to skip (no use case runs during `make ci`; only Witness needs them).
"""

from __future__ import annotations

import hashlib
import io
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INFRA = ROOT / ".toolchain" / "infra"

PG_VERSION = "19.0.0"
PG_MAVEN = "https://repo1.maven.org/maven2/io/zonky/test/postgres"
# (zonky artifact suffix, txz name inside the jar) -> SHA-256 of the jar (matches Maven Central's .sha256)
PG_BUILDS = {
    ("linux", "x86_64"): ("linux-amd64", "61dda90676c519d27ad2e0fa080e1ff94b16b01871337cbaf5eb446e16bda147"),
    ("darwin", "arm64"): ("darwin-arm64v8", "b1792b1bf3a8e36bd245e14095cdabb34eae93d8fe55e27a2d44938846efe1e7"),
}

MINIO_RELEASE = "RELEASE.2025-10-15T17-29-55Z"
MINIO_COMMIT = "9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a"  # git rev-parse of the tag above


def log(msg: str) -> None:
    print(f"infra: {msg}", flush=True)


def stamp_ok(path: Path, want: str) -> bool:
    try:
        return path.read_text().strip() == want
    except OSError:
        return False


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=300) as r:  # noqa: S310 (fixed https URL)
        return r.read()


def install_postgres() -> None:
    key = (platform.system().lower(), platform.machine().lower().replace("amd64", "x86_64").replace("aarch64", "arm64"))
    if key not in PG_BUILDS:
        log(f"no pinned PostgreSQL build for {key}; skipping")
        return
    suffix, sha = PG_BUILDS[key]
    dest = INFRA / "postgres"
    stamp = dest / ".stamp"
    want = f"{PG_VERSION} {suffix} {sha}"
    if stamp_ok(stamp, want) and (dest / "bin" / "postgres").exists():
        return
    url = f"{PG_MAVEN}/embedded-postgres-binaries-{suffix}/{PG_VERSION}/embedded-postgres-binaries-{suffix}-{PG_VERSION}.jar"
    blob = fetch(url)
    got = hashlib.sha256(blob).hexdigest()
    if got != sha:
        sys.exit(f"infra: PostgreSQL jar checksum mismatch: got {got}, want {sha}")
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        txz = [n for n in z.namelist() if n.endswith(".txz")]
        if len(txz) != 1:
            sys.exit("infra: PostgreSQL jar does not hold exactly one .txz")
        data = z.read(txz[0])
    tmp = Path(tempfile.mkdtemp(dir=INFRA))
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as t:
            t.extractall(tmp, filter="data")  # refuses absolute paths, .. and links that escape
        if dest.exists():
            shutil.rmtree(dest)
        tmp.rename(dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    stamp.write_text(want + "\n")
    log(f"PostgreSQL {PG_VERSION} ({suffix}, sha256 verified) -> {dest.relative_to(ROOT)}")


def install_minio() -> None:
    dest = INFRA / "minio"
    stamp = INFRA / ".minio.stamp"
    want = f"{MINIO_RELEASE} {MINIO_COMMIT}"
    if stamp_ok(stamp, want) and dest.exists():
        return
    go = shutil.which("go")
    if not go:
        log("no go on PATH; skipping MinIO")
        return
    gobin = Path(tempfile.mkdtemp(dir=INFRA))
    try:
        # Pin how modules are fetched and checked, whatever the caller's Go environment says:
        # every module comes from the public proxy and is checked against sum.golang.org.
        env = dict(
            os.environ,
            GOBIN=str(gobin),
            GOFLAGS="-mod=mod",
            CGO_ENABLED="0",
            GOTOOLCHAIN="local",
            GOPROXY="https://proxy.golang.org",
            GOSUMDB="sum.golang.org",
            GONOSUMDB="",
            GONOSUMCHECK="",
            GOPRIVATE="",
            GONOPROXY="",
            GOINSECURE="",
        )
        subprocess.run([go, "install", f"github.com/minio/minio@{MINIO_COMMIT}"], check=True, env=env, cwd=INFRA)
        shutil.move(str(gobin / "minio"), dest)
    finally:
        shutil.rmtree(gobin, ignore_errors=True)
    stamp.write_text(want + "\n")
    log(f"MinIO {MINIO_RELEASE} built from source (commit {MINIO_COMMIT[:12]}) -> {dest.relative_to(ROOT)}")


def main() -> None:
    if os.environ.get("PQL_SKIP_INFRA") == "1":
        log("PQL_SKIP_INFRA=1; skipping")
        return
    INFRA.mkdir(parents=True, exist_ok=True)
    install_postgres()
    install_minio()


if __name__ == "__main__":
    main()
