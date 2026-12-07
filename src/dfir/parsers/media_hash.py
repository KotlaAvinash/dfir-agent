"""Hash of the image *content*: MD5 + SHA-1 + SHA-256 in one pass.

Acquisition logs (FTK Imager, ewfacquire) record hashes of the acquired media, not of the container
files, so the container hash (the ``hash`` step) is never compared with them. An EWF set is read
through ``dissect.evidence`` (decompressed, in order); a raw image is read as one stream over its
split segments (``.001``, ``.002`` ...) in order. Only the evidence is read, ``rb``.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path

from dfir.intake.manifest import EvidenceItem
from dfir.pipeline.base import StepContext, StepOutput, register

_CHUNK = 8 << 20


def open_ewf(paths: list[Path]):
    """(content stream, handles to close) of the EWF segment set, in the order given."""
    from dissect.evidence.ewf import EWF

    handles = [open(p, "rb") for p in paths]
    try:
        return EWF(handles).open(), handles
    except BaseException:
        for h in handles:
            h.close()
        raise


def _seg_key(p: Path) -> str:
    return p.suffix.lower()  # .001 < .002 ; .e01 < .e02 < .e10 < .eaa


def _raw_stream(paths: list[Path]):
    for p in paths:
        with open(p, "rb") as fh:
            while block := fh.read(_CHUNK):
                yield block


def _ewf_stream(stream):
    while block := stream.read(_CHUNK):
        yield block


def _reuse_hash_step(art: dict | None, paths: list[Path]) -> dict | None:
    """The hash step's digests when they cover exactly these files in this order, else None."""
    if not isinstance(art, dict):
        return None
    for k in ("sha256", "md5", "sha1"):
        if not isinstance(art.get(k), str) or not art[k]:
            return None
    n = art.get("bytes")
    if not isinstance(n, int) or isinstance(n, bool):
        return None
    if art.get("files") != [str(p) for p in paths]:
        return None
    return art


@register
class MediaHash:
    name = "media_hash"
    emits_rows = False  # never writes rows.jsonl: takes no slot in the loader's order

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        paths = sorted([Path(item.path), *map(Path, item.segments)], key=_seg_key)
        command = ["dfir-media-hash", "md5+sha1+sha256", item.kind, *(str(p) for p in paths)]
        if item.kind not in ("ewf", "raw_disk"):
            return StepOutput("failed", notes=[f"media hash is not supported for {item.kind} images"],
                              tool="dfir-media-hash", tool_version="1", command=command)
        if item.kind == "raw_disk":
            reused = _reuse_hash_step(ctx.dep_artifacts.get("hash"), paths)
            if reused:
                return StepOutput(
                    "done",
                    artifacts={"media_md5": reused["md5"], "media_sha1": reused["sha1"],
                               "media_sha256": reused["sha256"], "media_bytes": reused["bytes"],
                               "duration_s": 0.0},
                    notes=["raw image: content = container; digests of the hash step reused "
                           "(no second read)"],
                    tool="dfir-media-hash", tool_version="1", command=command)
        md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
        total = 0
        handles: list = []
        t0 = time.monotonic()
        try:
            if item.kind == "ewf":
                stream, handles = open_ewf(paths)
                blocks = _ewf_stream(stream)
            else:
                blocks = _raw_stream(paths)
            for block in blocks:
                md5.update(block)
                sha1.update(block)
                sha256.update(block)
                total += len(block)
        except Exception as e:  # noqa: BLE001 - an unreadable image is a failed step, not a crash
            return StepOutput("failed", notes=[f"image content not hashed: {type(e).__name__}: {e}"],
                              tool="dfir-media-hash", tool_version="1", command=command)
        finally:
            for h in handles:
                try:
                    h.close()
                except Exception:  # noqa: BLE001
                    pass
        dur = round(time.monotonic() - t0, 1)
        return StepOutput(
            "done",
            artifacts={"media_md5": md5.hexdigest(), "media_sha1": sha1.hexdigest(),
                       "media_sha256": sha256.hexdigest(), "media_bytes": total, "duration_s": dur},
            notes=[f"hashed {total} bytes of image content in {dur}s"],
            tool="dfir-media-hash", tool_version="1", command=command)
