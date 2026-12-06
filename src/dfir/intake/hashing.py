"""Streaming hashing of evidence (read-only, ``rb`` only)."""

from __future__ import annotations

import hashlib
from pathlib import Path


def hash_files(paths: list[Path], chunk: int = 8 << 20) -> tuple[str, str]:
    """Return (sha256, md5) hex digests over the concatenation of ``paths``."""
    sha, md5 = hashlib.sha256(), hashlib.md5()
    for p in paths:
        with open(p, "rb") as f:
            while block := f.read(chunk):
                sha.update(block)
                md5.update(block)
    return sha.hexdigest(), md5.hexdigest()


def hash_files_all(paths: list[Path], chunk: int = 8 << 20) -> dict:
    """SHA-256, MD5 and SHA-1 over the concatenation of ``paths`` plus the byte count, in one pass."""
    sha, md5, sha1 = hashlib.sha256(), hashlib.md5(), hashlib.sha1()
    total = 0
    for p in paths:
        with open(p, "rb") as f:
            while block := f.read(chunk):
                sha.update(block)
                md5.update(block)
                sha1.update(block)
                total += len(block)
    return {"sha256": sha.hexdigest(), "md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "bytes": total}
