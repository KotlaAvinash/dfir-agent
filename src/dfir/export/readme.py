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
    ("03_parsed/", "parsed artifacts as CSV, by evidence label and category"),
    ("04_detections/", "detection-tool results (for example Hayabusa) as CSV"),
    ("05_timeline/", "the super-timeline and one timeline per host"),
    ("06_analysis/", "agent working files and transcripts"),
    ("07_reports/", "interim and final reports (final/report.md is the report)"),
    ("logs/", "the activity log and per-phase, tool and agent logs"),
    ("_system/", "the case database, manifest and resume state (tool-internal)"),
]


def _cell(s: object) -> str:
    text = str(s if s not in (None, "") else "-")
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _questions(case: Case) -> list[str]:
    path = case.state_dir / "questions.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return [f"- {_cell(q.get('id'))}: {_cell(q.get('text'))}" for q in data if isinstance(q, dict)]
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
