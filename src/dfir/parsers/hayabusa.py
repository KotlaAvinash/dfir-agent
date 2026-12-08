"""Hayabusa: scan extracted EVTX with Sigma rules and emit detection rows."""
from __future__ import annotations

import csv
import functools
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from dfir.activity import declare_file
from dfir.deps import rules_fingerprint
from dfir.intake.manifest import EvidenceItem
from dfir.pathsafe import fs_key
from dfir.pipeline.avblock import av_blocked, quarantine_note
from dfir.pipeline.base import StepContext, StepOutput, register

# Hayabusa 4.5.1 renamed ``csv-timeline`` to ``dfir-timeline`` (CSV is still its default output).
SUBCOMMAND = "dfir-timeline"
_MITRE = re.compile(r"T\d{4}(?:\.\d{3})?")
_VERSION = re.compile(r"Hayabusa\s+v?(\d+(?:\.\d+)+)", re.IGNORECASE)
_SEVERITY = {"info": "info", "informational": "info", "low": "low", "med": "medium",
             "medium": "medium", "high": "high", "crit": "critical", "critical": "critical"}
_MIN_TIMEOUT_S = 60
# ANSI/VT escape sequences (CSI, OSC ... BEL/ST, single-char escapes) and other C0 controls
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]"
                   r"|[\x00-\x08\x0b-\x1f\x7f]")

csv.field_size_limit(1 << 28)  # Details / ExtraFieldInfo can be very large


def build_argv(exe: Path, evtx_dir: Path, out_csv: Path, single_file: bool = False) -> list[str]:
    """Exact hayabusa command line: non-interactive, UTC, verbose profile, no rule update.

    Paths are made absolute: hayabusa runs with cwd = its own directory (so it finds
    ./rules and ./config), where relative case paths would resolve to the wrong place.
    ``single_file``: scan one EVTX file (``-f``) instead of a folder (``-d``, recursive).
    """
    return [str(Path(exe).resolve()), SUBCOMMAND,
            "-f" if single_file else "-d", str(Path(evtx_dir).resolve()),
            "-o", str(Path(out_csv).resolve()),
            "-p", "verbose",
            "-U",   # UTC timestamps
            "-w",   # no wizard prompt
            "-C",   # overwrite output
            "-q",   # no banner
            "-K",   # no colour
            "-N",   # no results summary
            "-Q"]   # do not write error logs outside our work dir


def _ts_utc(s: str) -> str | None:
    s = (s or "").strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S.%f %z", "%Y-%m-%d %H:%M:%S %z"):
        try:
            return datetime.strptime(s, fmt).astimezone(timezone.utc).isoformat()
        except ValueError:
            pass
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def csv_to_rows(csv_path: Path, evidence_id: str) -> Iterator[dict]:
    """Stream a Hayabusa verbose CSV as ``kind: detection`` rows."""
    with Path(csv_path).open("r", encoding="utf-8-sig", newline="") as fh:
        for rec in csv.DictReader(fh):
            title = rec.get("RuleTitle") or ""
            channel, eid = rec.get("Channel") or "", rec.get("EventID") or ""
            tags = f"{rec.get('MitreTags') or ''} {rec.get('MitreTactics') or ''}"
            mitre = list(dict.fromkeys(_MITRE.findall(tags)))
            level = (rec.get("Level") or "").strip().lower()
            yield {
                "kind": "detection",
                "rule_id": rec.get("RuleID") or title,
                "rule_name": title,
                "severity": _SEVERITY.get(level, "info"),
                "mitre": mitre,
                "event": {
                    "ts_utc": _ts_utc(rec.get("Timestamp") or ""),
                    "host": rec.get("Computer") or None,
                    "artifact": "hayabusa",
                    "event_type": f"{channel}:{eid}",
                    "message": f"{title} | {rec.get('Details') or ''}",
                    "extra": {k: v for k, v in rec.items() if k is not None},
                    "raw_ref": f"{evidence_id}:{channel}:{eid}#{rec.get('RecordID') or ''}",
                    "source_file": rec.get("EvtxFile") or None,
                },
            }


def _any_evtx(root: Path) -> bool:
    """Any ``.evtx`` under ``root`` (hayabusa ``-d`` scans sub-folders too)."""
    for _dirpath, _dirnames, filenames in os.walk(root):
        if any(n.lower().endswith(".evtx") for n in filenames):
            return True
    return False


@functools.lru_cache(maxsize=16)
def _probe_version(exe: str, mtime_ns: int) -> str:
    try:
        p = subprocess.run([exe, "help"], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL, cwd=str(Path(exe).parent))
        m = _VERSION.search((p.stdout or "") + (p.stderr or ""))
        return m.group(1) if m else "unknown"
    except Exception:
        return "unknown"


def _tool_version(exe: Path) -> str:
    """Hayabusa's version, probed once per (exe path, mtime)."""
    try:
        mtime = Path(exe).stat().st_mtime_ns
    except OSError:
        mtime = 0
    return _probe_version(str(exe), mtime)


_tool_version.cache_clear = _probe_version.cache_clear  # type: ignore[attr-defined]


def _log_tail(log: Path, n: int = 8) -> str:
    try:
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    lines = [_ANSI.sub("", x).strip() for x in lines]
    return " / ".join(x for x in [y for y in lines if y][-n:])


@register
class Hayabusa:
    name = "hayabusa"

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        # evtx_dir comes from the dissect_evtx_extract dependency (disk images) or evtx_dir /
        # evtx_file from evtx_source (loose EVTX log sources, scanned where they are)
        deps = [a for a in ctx.dep_artifacts.values() if isinstance(a, dict)]
        evtx_dir_s = next((a.get("evtx_dir") for a in deps if a.get("evtx_dir")), None)
        evtx_file_s = next((a.get("evtx_file") for a in deps if a.get("evtx_file")), None)
        # allowlist (loose EVTX sources): keep only detections from these member files
        allowed = next((a.get("include") for a in deps if a.get("include") is not None), None)
        include = {fs_key(p) for p in allowed} if allowed is not None else None
        evtx_dir = Path(evtx_dir_s).resolve() if evtx_dir_s else None
        single = evtx_dir is None and bool(evtx_file_s)
        if single:
            evtx_dir = Path(evtx_file_s).resolve()
        has_evtx = False
        if single:
            has_evtx = evtx_dir.is_file()
        elif evtx_dir is not None and evtx_dir.is_dir():
            has_evtx = _any_evtx(evtx_dir)
        if not has_evtx:
            return StepOutput("failed", notes=["no EVTX to scan"], tool="hayabusa")

        exe = Path(ctx.settings.tools.get("hayabusa", "")).resolve()
        if not exe.is_file():
            return StepOutput("failed", notes=[f"hayabusa executable not found: {exe}"],
                              tool="hayabusa")
        rules_fp = rules_fingerprint(exe.parent / "rules")
        version = f"{_tool_version(exe)} rules:{rules_fp[:12]}"

        work = Path(ctx.work_dir).resolve()
        work.mkdir(parents=True, exist_ok=True)
        out_csv = work / "hayabusa.csv"
        log = work / "hayabusa.log"
        out_csv.unlink(missing_ok=True)
        limit = ctx.timeout_s if ctx.timeout_s else ctx.settings.step_timeout_s
        timeout = max(_MIN_TIMEOUT_S, int(limit) - 60)
        argv = build_argv(exe, evtx_dir, out_csv, single)  # relative ./rules resolves against cwd
        cmd = {"command": list(argv), "log_file": log}

        def written(rows_file: Path | None = None, rows: int | None = None) -> list:
            """Declare every file this run left behind (also on failure: partial files count)."""
            outs = []
            if rows_file is not None and rows_file.is_file():
                outs.append(declare_file(rows_file, "jsonl", rows=rows))
            if out_csv.is_file():
                outs.append(declare_file(out_csv, "csv", rows=rows))
            if log.is_file():
                outs.append(declare_file(log, "text"))
            return outs

        try:
            with log.open("w", encoding="utf-8", errors="replace") as lf:
                proc = subprocess.run(argv, timeout=timeout, stdout=lf, stderr=lf,
                                      stdin=subprocess.DEVNULL, cwd=str(exe.parent))
        except subprocess.TimeoutExpired:
            return StepOutput("failed", notes=[f"hayabusa timed out after {timeout}s"],
                              tool="hayabusa", tool_version=version, outputs=written(), **cmd)
        except OSError as e:
            return StepOutput("failed", notes=[f"hayabusa could not start: {e}"],
                              tool="hayabusa", tool_version=version, outputs=written(), **cmd)

        have_csv = out_csv.is_file() and out_csv.stat().st_size > 0
        if proc.returncode != 0 and not have_csv:
            return StepOutput("failed", tool="hayabusa", tool_version=version, **cmd,
                              notes=[f"hayabusa exited {proc.returncode}: {_log_tail(log)}"],
                              outputs=written())

        rows_file = work / "rows.jsonl"
        n = dropped = no_file = 0
        notes: list[str] = []
        try:
            with rows_file.open("w", encoding="utf-8", newline="\n") as out:
                if have_csv:
                    for row in csv_to_rows(out_csv, item.evidence_id):
                        if include is not None:
                            src = (row.get("event") or {}).get("source_file")
                            if not src:
                                no_file += 1  # cannot tell whose file: never risk a double
                                continue
                            if fs_key(src) not in include:
                                dropped += 1  # another source's (or a duplicate) EVTX file
                                continue
                        out.write(json.dumps(row, ensure_ascii=True) + "\n")
                        n += 1
        except (OSError, csv.Error, UnicodeDecodeError) as e:
            if av_blocked(e, out_csv):  # B1: antivirus took the CSV: a limitation, run again later
                arts = {"csv": str(out_csv), "log": str(log), "rules_fingerprint": rules_fp}
                return StepOutput("partial" if n else "failed", rows_file if n else None, arts,
                                  [quarantine_note(out_csv.name)], tool="hayabusa",
                                  tool_version=version, outputs=written(rows_file, n),
                                  blocked=[out_csv.name], **cmd)
            return StepOutput("failed", tool="hayabusa", tool_version=version, **cmd,
                              notes=[f"could not read hayabusa CSV: {e}"],
                              outputs=written(rows_file, n))
        status = "done"
        if proc.returncode != 0:
            status = "partial"
            notes.append(f"hayabusa exited {proc.returncode}: {_log_tail(log)}")
        if dropped:
            notes.append(f"{dropped} detection(s) dropped: their EVTX file is not a member of this "
                         "log source (another source's file or a duplicate)")
        if no_file:
            notes.append(f"{no_file} detection(s) dropped: no EvtxFile value, so they cannot be "
                         "attributed to a member of this log source")
        if n == 0:
            notes.append("no detections")
        return StepOutput(status, rows_file, {"csv": str(out_csv), "log": str(log), "rules_fingerprint": rules_fp}, notes,
                          tool="hayabusa", tool_version=version, outputs=written(rows_file, n), **cmd)
