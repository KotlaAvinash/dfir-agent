from __future__ import annotations

import csv
import hashlib
from pathlib import Path

from dfir.activity import declare_file
from dfir.intake.hashing import hash_files, hash_files_all
from dfir.intake.manifest import EvidenceItem
from dfir.pipeline.base import StepContext, StepOutput, register

MEMBER_HASHES = "member_hashes.csv"
MEMBER_COLUMNS = ["path", "size", "sha256", "md5", "duplicate_of"]
_CHUNK = 8 << 20


@register
class HashStep:
    name = "hash"
    emits_rows = False  # never writes rows.jsonl: takes no slot in the loader's order

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        if item.members:
            return _hash_members(item, ctx)
        paths = [item.path, *item.segments]
        if (item.kind == "raw_disk" and item.acquisition_log
                and getattr(ctx.settings, "media_hash", "auto") != "off"):
            # a raw image's content is its container: SHA-1 and the byte count come from this one
            # read, so media_hash does not read the image again. Only when media_hash will run (a
            # log attached later: media_hash finds no SHA-1 here and reads the image itself)
            r = hash_files_all(paths)
            return StepOutput(
                status="done",
                rows_file=None,
                artifacts={"sha256": r["sha256"], "md5": r["md5"], "sha1": r["sha1"],
                           "bytes": r["bytes"], "files": [str(p) for p in paths]},
                tool="dfir-hash",
                tool_version="1",
                command=["dfir-hash", "sha256+md5+sha1", *(str(p) for p in paths)],
            )
        sha256, md5 = hash_files(paths)
        return StepOutput(
            status="done",
            rows_file=None,
            artifacts={"sha256": sha256, "md5": md5},
            tool="dfir-hash",
            tool_version="1",
            command=["dfir-hash", "sha256+md5", str(item.path), *(str(s) for s in item.segments)],
        )


def _hash_members(item: EvidenceItem, ctx: StepContext) -> StepOutput:
    """Log source: every member hashed on its own (``member_hashes.csv``) and the item hashed over
    the members in sorted path order, in one read of each file. A member identical to an earlier
    one (same sha256) is a duplicate: it is listed and later skipped by the parsers."""
    members = sorted(item.members, key=str)
    whole_sha, whole_md5 = hashlib.sha256(), hashlib.md5()
    rows: list[list] = []
    first: dict[str, str] = {}
    duplicates: dict[str, str] = {}
    notes: list[str] = []
    failed = False
    for m in members:
        sha, md5 = hashlib.sha256(), hashlib.md5()
        n = 0
        try:
            with open(m, "rb") as f:
                while block := f.read(_CHUNK):
                    for h in (sha, md5, whole_sha, whole_md5):
                        h.update(block)
                    n += len(block)
        except OSError as e:
            failed = True
            notes.append(f"member unreadable: {m}: {type(e).__name__}: {e}")
            rows.append([str(m), "", "", "", ""])
            continue
        digest = sha.hexdigest()
        orig = first.setdefault(digest, str(m))
        dup = orig if orig != str(m) else ""
        if dup:
            duplicates[str(m)] = dup
        rows.append([str(m), n, digest, md5.hexdigest(), dup])
    work = Path(ctx.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    out_csv = work / MEMBER_HASHES
    with open(out_csv, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(MEMBER_COLUMNS)
        w.writerows(rows)
    if duplicates:
        notes.append(f"{len(duplicates)} duplicate member(s) (identical sha256): parsed once")
    command = ["dfir-hash", "sha256+md5", "--per-member", str(out_csv), str(item.path),
               f"({len(members)} member file(s))"]
    outputs = [declare_file(out_csv, "csv", rows=len(rows))]
    if failed:  # an item hash over only some members would be misleading
        return StepOutput("failed", None, {"member_hashes": str(out_csv)}, notes, tool="dfir-hash",
                          tool_version="1", command=command, outputs=outputs)
    return StepOutput(
        status="done",
        rows_file=None,
        artifacts={"sha256": whole_sha.hexdigest(), "md5": whole_md5.hexdigest(),
                   "members": len(members), "duplicates": duplicates,
                   "member_hashes": str(out_csv)},
        notes=notes,
        tool="dfir-hash",
        tool_version="1",
        command=command,
        outputs=outputs,
    )
