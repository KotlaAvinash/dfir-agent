"""CASE_README.md: a plain-language front page of the case folder, rewritten after each phase."""
from __future__ import annotations

import json
import os

from dfir.activity import OutputFile, describe_file
from dfir.case import Case
from dfir.intake.manifest import Manifest

PHASES = ["identification", "preservation", "examination", "analysis", "reporting"]

_WHERE = [
    ("00_brief/", "the brief: what the investigator asked for"),
    ("01_evidence/", "evidence register (labels, hashes, status) and the chain-of-custody log"),
    ("02_extracted/", "files the tool extracted from the evidence, with a hashed index"),
    ("03_parsed/", "parsed artifacts as CSV, by evidence label and category; values are kept RAW "
                   "(exactly as parsed, no spreadsheet-formula escaping: treat a cell starting with "
                   "= + - @ as text, not a formula, when opening in a spreadsheet)"),
    ("04_detections/", "detection-tool results (for example Hayabusa) as CSV; formula-like cells are "
                       "escaped with a leading apostrophe, as in every report CSV"),
    ("05_timeline/", "the super-timeline and one timeline per host (rows without a timestamp are in "
                     "03_parsed only; events a detection already represents are in 04_detections only)"),
    ("06_analysis/", "agent working files and transcripts"),
    ("07_reports/", "interim and final reports (final/report.md is the report)"),
    ("logs/", "the activity log and per-phase, tool and agent logs"),
    ("_system/", "the case database, manifest and resume state (tool-internal). state/run.lock marks "
                 "a running case (a second run on it exits 2; a lock from another computer is treated "
                 "as stale, so do not run one case from two machines at once); tmp/ is scratch "
                 "(loader spill) and may be deleted when no run is active"),
]


def _cell(s: object) -> str:
    text = str(s if s not in (None, "") else "-")
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _questions(case: Case) -> list[str]:
    """Open questions from _system/state/questions.json ({"questions": [...]}; an older flat list
    is read too)."""
    path = case.state_dir / "questions.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        qs = data.get("questions") if isinstance(data, dict) else data
        out = [f"- {_cell(q.get('id'))} ({_cell(q.get('kind'))}, {_cell(q.get('label'))}): "
               f"{_cell(str(q.get('text') or '')[:300])}"
               for q in qs if isinstance(q, dict) and q.get("status", "open") == "open"
               and not q.get("rolled_up")]
        if out:
            if any(isinstance(q, dict) and q.get("kind") == "archive" and q.get("status", "open") == "open"
                   for q in qs):
                out += ["", "Archive passwords are used once and never stored; they are passed to 7-Zip on "
                        "its command line and may be visible to process monitoring (Sysmon, EDR) while "
                        "unpacking."]
            out.append("")
            out.append("Details, sample lines and how to answer: `QUESTIONS.md` "
                       "(`dfir answer --case-dir <case folder> <ID> \"<answer>\"`).")
        return out
    except Exception:  # noqa: BLE001
        return []


def render(case: Case, manifest: Manifest, phase_status: dict[str, str]) -> str:
    try:
        meta = case.meta()
    except Exception:  # noqa: BLE001
        meta = {}
    out = [f"# Case {_cell(meta.get('case') or case.dir.name)}", "",
           f"- Investigator: {_cell(meta.get('investigator'))}",
           f"- Created (UTC): {_cell(meta.get('created_utc'))}",
           f"- Tool version: {_cell(meta.get('tool_version'))}", "",
           "## Phase status", "", "| Phase | Status |", "|---|---|"]
    out += [f"| {p} | {_cell(phase_status.get(p, 'not started'))} |" for p in PHASES]
    out += ["", "## Evidence", ""]
    if manifest.items:
        out += ["| Label | Kind | Host | Status | SHA-256 |", "|---|---|---|---|---|"]
        out += [f"| {_cell(i.label or i.evidence_id)} | {_cell(i.kind)} | {_cell(i.host)} | "
                f"{_cell(i.status)} | {_cell((i.sha256 or '')[:12])} |" for i in manifest.items]
    else:
        out.append("No evidence registered yet.")
    if any(i.status == "missing" for i in manifest.items):
        out += ["", "Status `missing`: the evidence file was not found on the last run (or it moved and "
                "its sha256 no longer matches, so the new file is treated as new evidence). It is not "
                "analysed until it is back."]
    out += ["", "## Where things are", ""]
    out += [f"- `{d}`: {text}" for d, text in _WHERE]
    out += ["", "## Open questions", ""]
    out += _questions(case) or ["None"]
    return "\n".join(out) + "\n"


def write_case_readme(case: Case, manifest: Manifest, phase_status: dict[str, str]) -> OutputFile | None:
    """Rewrite CASE_README.md atomically. Never raises: returns None on failure."""
    final = case.readme_path
    tmp = final.with_name(final.name + ".tmp")
    try:
        tmp.write_text(render(case, manifest, phase_status), encoding="utf-8")
        os.replace(tmp, final)
        return describe_file(final, "md")
    except Exception:  # noqa: BLE001
        return None
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
