"""The extraction index (02_extracted/<label>/_index.csv) and its copy in the ``artifacts`` table.

Each extraction step writes its own rows to ``<work_dir>/index_part.csv``; the runner (one process)
merges them into ``_index.csv`` so parallel steps never write the same file.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path

from dfir.pathsafe import long_path

INDEX_COLUMNS = ["path_in_image", "extracted_path", "size_bytes", "sha256", "md5", "mtime_utc", "atime_utc",
                 "ctime_utc", "btime_utc", "status", "reason", "step"]


def fmt_time(ts) -> str:
    """A POSIX timestamp (or datetime) as ISO-8601 UTC; anything unusable -> ''."""
    try:
        if ts is None:
            return ""
        if isinstance(ts, datetime):
            dt = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        else:
            dt = datetime.fromtimestamp(float(ts), tz=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def stat_times(path) -> dict:
    """mtime/atime/ctime/btime of a (dissect or real) path; missing values are empty."""
    try:
        st = path.stat()
    except Exception:  # noqa: BLE001
        st = None
    get = lambda *names: next((getattr(st, n) for n in names if st is not None
                               and getattr(st, n, None) is not None), None)
    return {"mtime_utc": fmt_time(get("st_mtime")), "atime_utc": fmt_time(get("st_atime")),
            "ctime_utc": fmt_time(get("st_ctime")), "btime_utc": fmt_time(get("st_birthtime"))}


def copy_hashed(src, dest: Path) -> tuple[str, int, str]:
    """Copy ``src`` (opened 'rb') to ``dest`` computing sha256 and md5 in one pass; the file is read-only afterwards.
    An existing read-only ``dest`` is overwritten. A failed copy leaves no partial file."""
    with src.open("rb") as fi:
        return write_hashed(fi, dest)


def write_hashed(fi, dest: Path, check=None) -> tuple[str, int, str]:
    """Stream the binary file object ``fi`` into ``dest`` (sha256 and md5 while writing, read-only after).
    ``check(bytes_so_far)`` may raise to abort; a failed write leaves no partial file."""
    dest = long_path(dest)  # \\?\ form past ~250 characters (Windows): no 260-character limit
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        os.chmod(dest, stat.S_IWRITE | stat.S_IREAD)
    h, m, n = hashlib.sha256(), hashlib.md5(), 0
    try:
        with dest.open("wb") as fo:
            while chunk := fi.read(1024 * 1024):
                n += len(chunk)
                if check is not None:
                    check(n)
                h.update(chunk)
                m.update(chunk)
                fo.write(chunk)
    except BaseException:
        try:
            dest.unlink()
        except OSError:
            pass
        raise
    os.chmod(dest, stat.S_IREAD)
    return h.hexdigest(), n, m.hexdigest()


def write_index_part(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=INDEX_COLUMNS, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def _read(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def merge_index_part(index_csv: Path, part_csv: Path, step_id: str) -> int:
    """Rewrite ``index_csv``: rows of other steps kept, rows of ``step_id`` replaced by the part's.
    Returns the number of rows taken from the part."""
    new = _read(part_csv)
    for r in new:
        r["step"] = step_id
    keep = [r for r in _read(index_csv) if r.get("step") != step_id]
    write_index_part(index_csv, keep + new)
    return len(new)


def load_artifact_index(con, index_csv: Path, evidence_id: str) -> int:
    """Replace the evidence's ``artifacts`` rows with the ``status=done`` rows of the index."""
    done = [r for r in _read(index_csv) if r.get("status") == "done"]
    con.execute("BEGIN")
    try:
        con.execute("DELETE FROM artifacts WHERE evidence_id = ?", [evidence_id])
        for r in done:
            con.execute(
                "INSERT INTO artifacts(evidence_id, path, hashes, extracted_path, recovered) "
                "VALUES (?, ?, ?, ?, false)",
                [evidence_id, r["path_in_image"], json.dumps({"sha256": r["sha256"], "md5": r.get("md5") or ""}),
                 r["extracted_path"]])
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return len(done)
