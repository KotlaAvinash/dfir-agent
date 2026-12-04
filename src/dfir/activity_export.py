"""Exports of the activity log (CSV, Markdown, phase-log zip) and the completeness inventory.

Every reader here skips unparseable lines of ``activity.jsonl`` (a crash can leave a fragment).
Every export is written to a temp file next to its target and then ``os.replace``d into place.
"""
from __future__ import annotations

import csv
import json
import os
import zipfile
from pathlib import Path
from typing import Any, Callable, Iterable

from dfir.activity import PHASE_DIRS, OutputFile, describe_file
from dfir.report.markdown import _cell, _csv_safe

CSV_COLUMNS = ("seq", "run_id", "action_id", "ts_start", "ts_end", "duration_s", "phase", "kind", "actor",
               "action", "evidence_id", "tool", "tool_version", "status", "command", "output_path",
               "output_folder", "output_file", "format", "size_bytes", "sha256", "rows", "error", "message")
_OUT_COLS = (("output_path", "path"), ("output_folder", "folder"), ("output_file", "file"),
             ("format", "format"), ("size_bytes", "size_bytes"), ("sha256", "sha256"), ("rows", "rows"))
_MD_HEADER = "| Time (UTC) | Actor | Action | Evidence | Status | Duration | Outputs |"
_PHASE_LOG_NAMES = {"phase.log", "phase.jsonl"}


def read_activity(case_dir: Path) -> list[dict[str, Any]]:
    """All parseable records of ``activity.jsonl`` in file order (fragments are skipped)."""
    out: list[dict[str, Any]] = []
    path = Path(case_dir) / "activity.jsonl"
    if not path.exists():
        return out
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            try:
                r = json.loads(ln)
            except ValueError:
                continue
            if isinstance(r, dict):
                out.append(r)
    return out


def _outputs(rec: dict[str, Any]) -> list[dict[str, Any]]:
    outs = rec.get("outputs")
    return [o for o in outs if isinstance(o, dict)] if isinstance(outs, list) else []


def logged_paths(records: Iterable[dict[str, Any]]) -> set[str]:
    return {str(o["path"]) for r in records for o in _outputs(r) if o.get("path")}


def _command(cmd: Any) -> str:
    if cmd is None:
        return ""
    if isinstance(cmd, (list, tuple)):
        return " ".join(f'"{c}"' if " " in str(c) else str(c) for c in cmd)
    return str(cmd)


def _atomic(out: Path, write: Callable[[Path], None]) -> None:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    try:
        write(tmp)
        os.replace(tmp, out)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def export_csv(case_dir: Path, out: Path) -> int:
    """One row per output object (or one row with empty output columns); returns the row count."""
    rows: list[list[Any]] = []
    for r in read_activity(case_dir):
        base = {k: r.get(k) for k in CSV_COLUMNS if k not in dict(_OUT_COLS)}
        base["command"] = _command(r.get("command"))
        for o in _outputs(r) or [None]:
            row = dict(base)
            for col, key in _OUT_COLS:
                row[col] = None if o is None else o.get(key)
            rows.append([_csv_safe("" if row[c] is None else row[c]) for c in CSV_COLUMNS])

    def write(tmp: Path) -> None:
        with open(tmp, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, lineterminator="\r\n")
            w.writerow(CSV_COLUMNS)
            w.writerows(rows)

    _atomic(out, write)
    return len(rows)


def _dur(d: Any) -> str:
    return "" if d is None else f"{d:.3f}s" if isinstance(d, (int, float)) else str(d)


def export_md(case_dir: Path, out: Path) -> None:
    """A chronological table per phase (phase order), then the system records."""
    recs = read_activity(case_dir)
    sections = [(f"{i}. {ph.capitalize()}", ph) for i, ph in enumerate(PHASE_DIRS, 1)]
    sections.append(("System", "system"))
    md = ["# Activity log", ""]
    for title, ph in sections:
        md += [f"## {title}", ""]
        mine = [r for r in recs if r.get("phase") == ph
                or (ph == "system" and r.get("phase") not in PHASE_DIRS)]
        if not mine:
            md += ["_No records._", ""]
            continue
        md += [_MD_HEADER, "|---|---|---|---|---|---|---|"]
        for r in mine:
            outs = "<br>".join(f"{_cell(o.get('path'))} · {_cell(o.get('format'))}" for o in _outputs(r))
            md.append("| " + " | ".join([
                _cell(r.get("ts_start")), _cell(r.get("actor")), _cell(r.get("action")),
                _cell(r.get("evidence_id")), _cell(r.get("status")), _cell(_dur(r.get("duration_s"))),
                outs]) + " |")
        md.append("")

    def write(tmp: Path) -> None:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(md))

    _atomic(out, write)


def zip_phase_logs(case_dir: Path, out: Path) -> None:
    """Zip everything under ``logs/``; arcnames are relative to the case dir (``logs/...``)."""
    case_dir = Path(case_dir)
    files = sorted(p for p in (case_dir / "logs").rglob("*") if p.is_file())

    def write(tmp: Path) -> None:
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for p in files:
                z.write(p, p.relative_to(case_dir).as_posix())

    _atomic(out, write)


def _excluded(case_dir: Path, p: Path) -> bool:
    rel = p.relative_to(case_dir)
    if rel.as_posix() == "activity.jsonl" or p.name.endswith(".duckdb.wal"):
        return True
    return rel.parts[0] == "logs" and p.name in _PHASE_LOG_NAMES


def inventory_undeclared(case_dir: Path, logged_paths: set[str]) -> list[OutputFile]:
    """Every file under the case dir that no record declares (format guessed from the extension)."""
    case_dir = Path(case_dir).resolve()
    found: list[OutputFile] = []
    for p in sorted(case_dir.rglob("*")):
        if not p.is_file() or _excluded(case_dir, p) or str(p.resolve()) in logged_paths:
            continue
        o = describe_file(p, p.suffix.lower().lstrip(".") or "bin")
        o.undeclared = True
        found.append(o)
    return found
