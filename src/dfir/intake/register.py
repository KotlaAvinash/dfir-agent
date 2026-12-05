"""01_evidence/evidence_register.csv: one row per evidence item, rewritten atomically.

Log sources also get ``01_evidence/log_sources/<label>_files.csv`` (every member file with its own
hashes, from the hash step's ``member_hashes.csv``, and the member it duplicates)."""
from __future__ import annotations

import csv
import os
from pathlib import Path

from dfir.activity import OutputFile, describe_file
from dfir.case import Case
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.report.markdown import _csv_safe

REGISTER_COLUMNS = ["evidence_id", "label", "host", "os", "kind", "log_type", "original_path",
                    "segments", "size_bytes", "sha256", "md5", "acquisition_hashes",
                    "acquisition_match", "status", "notes"]
MEMBER_LIST_COLUMNS = ["path", "size", "sha256", "md5", "duplicate_of"]
HASH_STEP = "hash"


def _log_type(i: EvidenceItem) -> str:
    if not i.source_key:
        return ""
    return f"{i.log_type} ({i.log_status}, {(i.log_score or 0):.2f})"


def _acq_hashes(i: EvidenceItem) -> str:
    """``md5:...; sha1:...``: the hashes of the image content as recorded in its acquisition log."""
    h = i.acquisition_hashes or {}
    return "; ".join(f"{a}:{h[a]}" for a in sorted(h, key=lambda a: (a not in ("md5", "sha1", "sha256"), a)))


def _notes(i: EvidenceItem) -> list[str]:
    notes = list(i.notes)
    if i.source_key:
        if i.log_tz:
            notes.append(f"tz: {i.log_tz}")
        elif i.log_naive_ts:  # only profiles whose timestamps carry no offset
            notes.append("tz: assumed UTC")
        if i.log_year:
            notes.append(f"year: {i.log_year}")
        if i.duplicates:
            notes.append(f"{len(i.duplicates)} duplicate member(s) skipped")
    return notes


def _atomic_csv(final: Path, header: list[str], rows) -> int:
    tmp = final.with_name(final.name + ".tmp")
    n = 0
    try:
        with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(header)
            for row in rows:
                w.writerow([_csv_safe(c) for c in row])
                n += 1
        os.replace(tmp, final)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    return n


def write_register(case: Case, manifest: Manifest) -> OutputFile:
    case.evidence_dir.mkdir(parents=True, exist_ok=True)
    final = case.register_path
    rows = ([i.evidence_id, i.label or "", i.host or "", i.os or "", i.kind, _log_type(i),
             str(i.path), "; ".join(str(s) for s in i.segments), i.size,
             i.sha256 or "", i.md5 or "", _acq_hashes(i), i.acquisition_match or "", i.status,
             "; ".join(_notes(i))]
            for i in manifest.items)
    n = _atomic_csv(final, REGISTER_COLUMNS, rows)
    return describe_file(final, "csv", rows=n)


def _member_hashes(case: Case, item: EvidenceItem) -> dict[str, tuple[str, str]]:
    """path -> (sha256, md5) from the hash step, only when that hash is current (a changed
    source has no item hash until its hash step has run again)."""
    if not item.sha256:
        return {}
    p = case.work_dir / item.evidence_id / HASH_STEP / "member_hashes.csv"
    out: dict[str, tuple[str, str]] = {}
    try:
        with open(p, encoding="utf-8", newline="") as fh:
            for r in csv.DictReader(fh):
                out[r.get("path") or ""] = (r.get("sha256") or "", r.get("md5") or "")
    except (OSError, csv.Error, UnicodeDecodeError):
        return {}
    return out


def write_member_lists(case: Case, manifest: Manifest) -> list[OutputFile]:
    """``01_evidence/log_sources/<label>_files.csv`` for every log source."""
    outs: list[OutputFile] = []
    sources = [i for i in manifest.items if i.source_key and i.members]
    if not sources:
        return outs
    d = case.evidence_dir / "log_sources"
    d.mkdir(parents=True, exist_ok=True)
    for it in sources:
        hashes = _member_hashes(case, it)
        rows = []
        for m in it.members:
            try:
                size: object = os.path.getsize(m)
            except OSError:
                size = ""
            sha, md5 = hashes.get(str(m), ("", ""))
            rows.append([str(m), size, sha, md5, it.duplicates.get(str(m), "")])
        final = d / f"{it.label or it.evidence_id}_files.csv"
        n = _atomic_csv(final, MEMBER_LIST_COLUMNS, rows)
        outs.append(describe_file(final, "csv", rows=n))
    return outs
