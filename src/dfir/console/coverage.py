"""Artifact coverage per evidence item: for every artifact_engine key (and YARA), what the extraction
found and what its step made of it. Reads the extraction index (``02_extracted/<label>/_index.csv``)
and the steps derived from the activity log; never the case database.

state: parsed (rows loaded) | no_records (the step finished, no rows) | not_parsed (input found,
no finished step) | missing (no input in the extraction) | failed (the step failed) |
engine_dissect (the key's artifact_engine is dissect: a dissect_<group> step parses it).
"""
from __future__ import annotations

import csv
import re
from pathlib import Path

from dfir.eztools import catalog

INDEX_NAME = "_index.csv"
YARA_KEY = "yara"
YARA_STEP = "yara_scan"
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]+")
_BRACES = re.compile(r"\{([^{}]*)\}")
_INDEX_MAX_ROWS = 2_000_000


def _expand(pattern: str) -> list[str]:
    m = _BRACES.search(pattern)
    if m is None:
        return [pattern]
    out: list[str] = []
    for alt in m.group(1).split(","):
        out.extend(_expand(pattern[:m.start()] + alt + pattern[m.end():]))
    return out


def _glob_re(pattern: str) -> re.Pattern:
    """A run.inputs glob (relative to a drive root; ``**/``, ``*``, ``?``) as a case-insensitive regex."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z", re.IGNORECASE)


def _patterns(tool: str) -> list[re.Pattern]:
    t = catalog.TOOLS.get(tool)
    return [_glob_re(p) for g in (t.inputs if t else ()) for p in _expand(g)]


def _index_paths(case_dir: Path, label: str) -> list[str] | None:
    """The in-image paths (drive prefix stripped, / separated) of the index rows with status done;
    None when the evidence has no extraction index."""
    path = Path(case_dir) / "02_extracted" / label / INDEX_NAME
    if not path.is_file():
        return None
    out: list[str] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            for n, row in enumerate(csv.DictReader(fh)):
                if n >= _INDEX_MAX_ROWS:
                    break
                if (row.get("status") or "") != "done":
                    continue
                p = (row.get("path_in_image") or "").replace("\\", "/")
                out.append(_DRIVE.sub("", p).lstrip("/"))
    except (OSError, csv.Error):
        return out
    return out


def _found(key: str, tool: str, paths: list[str]) -> int:
    if key == "evtx":  # event logs may lie anywhere (exported copies): count every .evtx
        return sum(1 for p in paths if p.lower().endswith(".evtx"))
    pats = _patterns(tool)
    return sum(1 for p in paths if any(r.match(p) for r in pats))


def _state(engine: str, found: int, step: dict | None) -> str:
    if engine == "dissect":
        return "engine_dissect"
    status = step.get("status") if step else None
    rows = (step.get("rows") or 0) if step else 0
    if status in ("failed", "interrupted"):
        return "failed"
    if status in ("done", "partial") and rows > 0:
        return "parsed"
    if found == 0:
        return "missing"
    if status in ("done", "partial", "skipped"):
        return "no_records"
    return "not_parsed"


def _row(key, family, tool, engine, found, step_id, step) -> dict:
    return {"key": key, "family": family, "tool": tool, "engine": engine, "found": found,
            "parsed_rows": (step.get("rows") or 0) if step else 0, "step_id": step_id,
            "step_status": step.get("status") if step else None, "state": _state(engine, found, step)}


def coverage(case_dir: Path, manifest: list[dict], steps: list[dict], settings) -> dict:
    """``{"items": [{"evidence_id", "label", "artifacts": [...]}]}`` for every item that has an
    extraction index or a step covered here (EZ steps, yara_scan)."""
    ez_steps = {t.step for t in catalog.TOOLS.values() if t.step} | {YARA_STEP}
    by: dict[tuple, dict] = {}
    for s in steps:  # the steps list is in action order: the latest step of an id wins
        by[(s.get("evidence_id"), s.get("action"))] = s
    items = []
    for it in manifest:
        eid = it.get("evidence_id")
        label = it.get("label") or eid
        if not isinstance(label, str) or not label or "/" in label or "\\" in label or label in (".", ".."):
            continue
        paths = _index_paths(case_dir, label)
        if paths is None and not any(k[0] == eid and k[1] in ez_steps for k in by):
            continue
        paths = paths or []
        arts = []
        for key, (tool, _prefixes, _fallback) in catalog.ENGINE_KEYS.items():
            step_id = catalog.TOOLS[tool].step
            arts.append(_row(key, catalog.family_for_key(key), tool, catalog.engine_for(key, settings),
                             _found(key, tool, paths), step_id, by.get((eid, step_id))))
        arts.append(_row(YARA_KEY, "malware", "yara", "yara", len(paths), YARA_STEP, by.get((eid, YARA_STEP))))
        items.append({"evidence_id": eid, "label": label, "artifacts": arts})
    return {"items": items}
