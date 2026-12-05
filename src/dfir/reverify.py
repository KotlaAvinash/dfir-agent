"""End-of-run evidence re-verification and custody step-input binding (Plan H2).

Everything here only READS evidence. A mismatch is reported, never raised.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from dfir.custody import Custody
from dfir.intake.hashing import hash_files
from dfir.intake.manifest import Manifest


@dataclass
class Reverified:
    evidence_id: str
    name: str
    result: str  # match | mismatch | unreadable | not hashed at intake
    expected_sha256: str = ""
    expected_md5: str = ""
    found_sha256: str = ""
    found_md5: str = ""
    error: str = ""


def _files(item) -> list[Path]:
    """The files hashed at intake: members in sorted path order (log source), else the file and
    its segments."""
    if item.members:
        return sorted(item.members, key=str)
    return [item.path, *item.segments]


def reverify_manifest(manifest: Manifest) -> list[Reverified]:
    """Re-hash (SHA-256 + MD5, exactly as at intake) every item that has an intake hash.
    Merged items are hashed as members of their log source, so they are skipped."""
    out: list[Reverified] = []
    for it in manifest.items:
        if it.status in ("merged", "missing"):  # a missing file is reported as such, not re-hashed
            continue
        base = dict(evidence_id=it.evidence_id, name=it.path.name,
                    expected_sha256=it.sha256 or "", expected_md5=it.md5 or "")
        if not it.sha256:
            out.append(Reverified(result="not hashed at intake", **base))
            continue
        try:
            sha, md5 = hash_files(_files(it))
        except OSError as e:
            out.append(Reverified(result="unreadable", error=f"{type(e).__name__}: {e}", **base))
            continue
        ok = sha == it.sha256 and (not it.md5 or md5 == it.md5)
        out.append(Reverified(result="match" if ok else "mismatch", found_sha256=sha, found_md5=md5, **base))
    return out


def _read_records(path: Path) -> list[dict]:
    recs: list[dict] = []
    try:
        with open(path, "rb") as fh:
            for raw in fh:
                try:
                    r = json.loads(raw.decode("utf-8"))
                except ValueError:
                    continue
                if isinstance(r, dict):
                    recs.append(r)
    except OSError:
        pass
    return recs


def bind_step_inputs(custody: Custody, manifest: Manifest) -> int:
    """Parse records written before the item's hash existed carry an empty ``input_sha256``.
    Existing lines are never edited: for each such record whose item is hashed now, append a
    ``step_input_bound`` record naming the step and the input sha256/md5. Idempotent. Returns
    the number appended."""
    recs = _read_records(custody.path)
    bound = {(r.get("evidence_id"), r.get("step"), r.get("parse_started_utc"), r.get("parse_finished_utc"))
             for r in recs if r.get("action") == "step_input_bound"}
    n = 0
    for r in recs:
        if r.get("action") != "parse" or r.get("input_sha256"):
            continue
        key = (r.get("evidence_id"), r.get("step"), r.get("started_utc"), r.get("finished_utc"))
        try:
            it = manifest.get(r.get("evidence_id") or "")
        except KeyError:
            continue
        if not it.sha256 or key in bound:
            continue
        custody.record("step_input_bound", tool="dfir", args=[str(r.get("step")), str(r.get("evidence_id"))],
                       input_sha256=it.sha256, outputs=[f"sha256:{it.sha256}", f"md5:{it.md5}"],
                       evidence_id=r.get("evidence_id"), step=r.get("step"), md5=it.md5,
                       parse_started_utc=r.get("started_utc"), parse_finished_utc=r.get("finished_utc"),
                       parse_status=r.get("status"))
        bound.add(key)
        n += 1
    return n
