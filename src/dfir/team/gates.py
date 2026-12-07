"""Quality gates: a deterministic checklist, the Quality Auditor, one rework loop and the QA notes."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from dfir.activity import OutputFile, describe_file
from dfir.agents.lead import _fence
from dfir.agents.tools import _wrap
from dfir.intake.manifest import DISK_KINDS, Manifest
from dfir.pipeline.runner import StepRecord
from dfir.team.board import BoardError
from dfir.team.deliberation import DebateOutcome
from dfir.team.env import TeamEnv
from dfir.team.parse import parse_json_object
from dfir.team.records import Task
from dfir.team.roles import OTHER, ROLES, family_of

PHASES = ("identification", "preservation", "examination", "analysis", "reporting")

_CLOSE = re.compile(r"</evidence_data>", re.I)
_LESSON_MAX = 500
_ASSESSMENT_MAX = 6000
_REASON_MAX = 500
_MSG_MAX = 300
_GAP = "INTERVAL 24 HOUR"


@dataclass
class Issue:
    check_id: str
    severity: str  # high | medium | low
    message: str


@dataclass
class CheckResult:
    check_id: str
    description: str
    issues: list[Issue] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.issues


@dataclass
class GateInput:
    manifest: Manifest
    step_records: list[StepRecord]
    brief: str
    hypotheses: list[str]
    outcomes: list[DebateOutcome]
    report_text: str | None = None


@dataclass
class GateResult:
    phase: str
    checks: list[CheckResult]
    after: list[CheckResult]
    assessment: str
    accepted: list[str]
    declined: list[str]
    reworked: list[str]
    open_issues: list[Issue]
    notes_path: Path
    lessons: list[str]
    outputs: list[OutputFile]


def _one(text: object, limit: int = _MSG_MAX) -> str:
    return " ".join(str(text).split())[:limit]


# ------------------------------------------------------------------ checks

def _unidentified_items(env: TeamEnv, inp: GateInput) -> list[Issue]:
    return [Issue("unidentified_items", "medium",
                  f"{i.evidence_id} ({_one(i.path.name)}): kind {i.kind}, log status {i.log_status or '-'}")
            for i in inp.manifest.items
            if i.kind == "unknown" or i.log_status in ("unknown", "tentative")]


def _missing_host(env: TeamEnv, inp: GateInput) -> list[Issue]:
    return [Issue("missing_host", "medium", f"{i.evidence_id}: {i.kind} image without a host name")
            for i in inp.manifest.items if i.kind in DISK_KINDS and i.host is None]


def _unknown_timezone(env: TeamEnv, inp: GateInput) -> list[Issue]:
    return [Issue("unknown_timezone", "medium",
                  f"{i.evidence_id}: timestamps carry no offset and no timezone is known (UTC assumed)")
            for i in inp.manifest.items if i.log_naive_ts and i.log_tz is None]


def _no_brief(env: TeamEnv, inp: GateInput) -> list[Issue]:
    if inp.brief and inp.brief.strip():
        return []
    return [Issue("no_brief", "medium", "no case brief was given")]


def _missing_hash(env: TeamEnv, inp: GateInput) -> list[Issue]:
    return [Issue("missing_hash", "high", f"{i.evidence_id}: no SHA-256 recorded")
            for i in inp.manifest.items if not i.sha256]


def _acquisition_mismatch(env: TeamEnv, inp: GateInput) -> list[Issue]:
    return [Issue("acquisition_mismatch", "high",
                  f"{i.evidence_id}: image hash does not match the acquisition log")
            for i in inp.manifest.items if i.acquisition_match == "mismatch"]


def _encrypted_items(env: TeamEnv, inp: GateInput) -> list[Issue]:
    return [Issue("encrypted_items", "medium", f"{i.evidence_id}: encrypted, content not examined")
            for i in inp.manifest.items if i.encrypted]


def _steps(inp: GateInput, statuses: tuple[str, ...]) -> list[StepRecord]:
    return [s for s in inp.step_records if s.status in statuses]


def _failed_steps(env: TeamEnv, inp: GateInput) -> list[Issue]:
    return [Issue("failed_steps", "high", f"{s.evidence_id} step {s.step_id}: {s.status}"
                  + (f" ({_one(s.notes[0])})" if s.notes else ""))
            for s in _steps(inp, ("failed", "partial"))]


def _skipped_steps(env: TeamEnv, inp: GateInput) -> list[Issue]:
    return [Issue("skipped_steps", "low", f"{s.evidence_id} step {s.step_id}: skipped")
            for s in _steps(inp, ("skipped",))]


def _unexamined_evidence(env: TeamEnv, inp: GateInput) -> list[Issue]:
    seen = {s.evidence_id for s in inp.step_records}
    return [Issue("unexamined_evidence", "high", f"{i.evidence_id}: no processing step ran")
            for i in inp.manifest.items
            if i.status not in ("unsupported", "encrypted", "merged", "attached", "listed", "unpacked")
            and i.evidence_id not in seen]


def _no_events(env: TeamEnv, inp: GateInput) -> list[Issue]:
    n = env.con.execute("SELECT count(*) FROM events").fetchone()[0]
    if n == 0 and inp.step_records:
        return [Issue("no_events", "high", "processing steps ran but the events table is empty")]
    return []


def _hypothesis_labels(hypotheses: list[str]) -> list[tuple[str, str]]:
    out = []
    for n, h in enumerate(hypotheses, start=1):
        m = re.match(r"\s*(H\d+)\b", str(h))
        out.append((m.group(1) if m else f"H{n}", str(h)))
    return out


def _untested_hypotheses(env: TeamEnv, inp: GateInput) -> list[Issue]:
    tasks = env.board.list()
    issues = []
    for label, text in _hypothesis_labels(inp.hypotheses):
        pat = re.compile(rf"\b{re.escape(label)}\b")
        if not any(pat.search(f"{t.title}\n{t.detail}") for t in tasks):
            issues.append(Issue("untested_hypotheses", "medium",
                                f"{label} has no task that tests it: {_one(text, 120)}"))
    return issues


def _families_without_work(env: TeamEnv, inp: GateInput) -> list[Issue]:
    # NULL, 'other' and unknown families are all analysed by the catch-all specialist-other
    fams = sorted({family_of(r[0]) for r in env.con.execute("SELECT DISTINCT family FROM events").fetchall()})
    issues = []
    for fam in fams:
        role = f"specialist-{fam}"
        if not env.board.list(status="done", role=role):
            what = "uncategorised or unknown-family data" if fam == OTHER else f"family {fam}"
            issues.append(Issue("families_without_work", "medium",
                                f"{what} has events but {role} completed no task"))
    return issues


def _open_tasks(env: TeamEnv, inp: GateInput) -> list[Issue]:
    return [Issue("open_tasks", "medium",
                  f"{t.id} [{t.status}] {t.assigned_role}: {_one(t.title, 120)}")
            for t in env.board.list() if t.status in ("open", "working")]


def _timeline_gaps(env: TeamEnv, inp: GateInput) -> list[Issue]:
    rows = env.con.execute(
        f"SELECT prev, ts, count(*) OVER () FROM (SELECT ts_utc AS ts, "
        f"lag(ts_utc) OVER (ORDER BY ts_utc, id) AS prev FROM events WHERE ts_utc IS NOT NULL) "
        f"WHERE prev IS NOT NULL AND ts - prev >= {_GAP} ORDER BY prev LIMIT 5").fetchall()
    if not rows:
        return []
    total = rows[0][2]
    listed = "; ".join(f"{p:%Y-%m-%d %H:%M} to {t:%Y-%m-%d %H:%M} UTC" for p, t, _ in rows)
    return [Issue("timeline_gaps", "low",
                  f"{total} gap(s) of 24 hours or more between consecutive events: {listed}"
                  + (" ..." if total > len(rows) else ""))]


def _no_findings(env: TeamEnv, inp: GateInput) -> list[Issue]:
    n = env.con.execute("SELECT count(*) FROM events").fetchone()[0]
    if n > 0 and not any(o.outcome != "rejected" for o in inp.outcomes):
        return [Issue("no_findings", "medium", "events exist but no finding survived review")]
    return []


def _finding_row(env: TeamEnv, finding_id: int):
    return env.con.execute("SELECT confidence, event_ids FROM findings WHERE id = ?",
                           [finding_id]).fetchone()


def _uncited_supported(env: TeamEnv, inp: GateInput) -> list[Issue]:
    issues = []
    for o in inp.outcomes:
        if o.outcome != "supported":
            continue
        row = _finding_row(env, o.finding_id)
        if row is None or not row[1]:
            issues.append(Issue("uncited_supported", "high",
                                f"F{o.finding_id} is supported but cites no events"))
    return issues


def _confidence_mismatch(env: TeamEnv, inp: GateInput) -> list[Issue]:
    issues = []
    for o in inp.outcomes:
        if o.outcome != "supported":
            continue
        row = _finding_row(env, o.finding_id)
        if row is not None and row[0] != o.confidence:
            issues.append(Issue("confidence_mismatch", "medium",
                                f"F{o.finding_id}: database confidence {row[0]} but the vote gave "
                                f"{o.confidence}"))
    return issues


def _contested_missing(env: TeamEnv, inp: GateInput) -> list[Issue]:
    if inp.report_text is None:
        return []
    return [Issue("contested_missing", "high",
                  f"F{o.finding_id} is contested but its title is not in the report: {_one(o.title, 120)}")
            for o in inp.outcomes if o.outcome == "contested" and o.title not in inp.report_text]


Check = tuple[str, str, Callable[[TeamEnv, GateInput], list[Issue]]]

CHECKS: dict[str, list[Check]] = {
    "identification": [
        ("unidentified_items", "Every item is identified (kind and log type known)", _unidentified_items),
        ("missing_host", "Every disk image has a host name", _missing_host),
        ("unknown_timezone", "Naive timestamps have a known timezone", _unknown_timezone),
        ("no_brief", "A case brief exists", _no_brief),
    ],
    "preservation": [
        ("missing_hash", "Every item has a SHA-256", _missing_hash),
        ("acquisition_mismatch", "Image hashes match the acquisition logs", _acquisition_mismatch),
        ("encrypted_items", "No encrypted items are left unexamined", _encrypted_items),
    ],
    "examination": [
        ("failed_steps", "No processing step failed or was partial", _failed_steps),
        ("skipped_steps", "No processing step was skipped", _skipped_steps),
        ("unexamined_evidence", "Every examinable item had processing steps", _unexamined_evidence),
        ("no_events", "Processing produced events", _no_events),
    ],
    "analysis": [
        ("untested_hypotheses", "Every hypothesis has a task", _untested_hypotheses),
        ("families_without_work", "Every data family with events had specialist work",
         _families_without_work),
        ("open_tasks", "No task is still open or working", _open_tasks),
        ("timeline_gaps", "No gap of 24 hours or more in the timeline", _timeline_gaps),
        ("no_findings", "At least one finding survived review", _no_findings),
    ],
    "reporting": [
        ("uncited_supported", "Every supported finding cites events", _uncited_supported),
        ("confidence_mismatch", "Finding confidence matches the vote", _confidence_mismatch),
        ("contested_missing", "Contested findings appear in the report", _contested_missing),
    ],
}


def run_checklist(env: TeamEnv, phase: str, inp: GateInput) -> list[CheckResult]:
    results = []
    for check_id, description, fn in CHECKS[phase]:
        try:
            issues = list(fn(env, inp))
        except Exception as e:  # noqa: BLE001 - a broken check is itself an issue, never a crash
            issues = [Issue("check_error", "medium", f"{check_id}: {type(e).__name__}: {_one(e)}")]
        results.append(CheckResult(check_id, description, issues))
    return results


def render_checklist(results: list[CheckResult]) -> str:
    lines = []
    for r in results:
        if r.passed:
            lines.append(f"- PASS {r.check_id}: {r.description}")
            continue
        lines.append(f"- ISSUES ({len(r.issues)}) {r.check_id}: {r.description}")
        lines += [f"  - [{i.severity}] {_one(i.message)}" for i in r.issues]
    return "\n".join(lines)


# ------------------------------------------------------------- model replies

def _tail(text: str) -> str:
    """The reply text after the last closing evidence tag (data echoed from tools is not an answer)."""
    ends = [m.end() for m in _CLOSE.finditer(text or "")]
    return text[ends[-1]:] if ends else (text or "")


def _parse_auditor(text: str) -> tuple[str, list[str]]:
    tail = _tail(text)
    obj = parse_json_object(tail, ("assessment",))
    if obj is None or not isinstance(obj["assessment"], str):
        return tail.strip()[:_ASSESSMENT_MAX], []
    lessons = obj.get("lessons")
    keep = [x for x in lessons if isinstance(x, str) and x.strip()] if isinstance(lessons, list) else []
    return obj["assessment"].strip()[:_ASSESSMENT_MAX], keep


def _parse_decisions(text: str) -> dict[str, tuple[bool, str]]:
    obj = parse_json_object(_tail(text), ("decisions",))
    if obj is None or not isinstance(obj["decisions"], list):
        return {}
    out: dict[str, tuple[bool, str]] = {}
    for d in obj["decisions"]:
        if not isinstance(d, dict):
            continue
        tid, accept, reason = d.get("task_id"), d.get("accept"), d.get("reason", "")
        if not isinstance(tid, str) or not isinstance(accept, bool) or tid in out:
            continue
        out[tid] = (accept, reason[:_REASON_MAX] if isinstance(reason, str) else "")
    return out


def _auditor_task(phase: str) -> str:
    return (f"Quality gate for the {phase} phase. Load the skill qa-{phase}, read the gate checklist "
            f"with gate_checklist and review the phase records (task_board, findings, evidence_register, "
            f"step_results). Propose a rework task with propose_task for anything that is incomplete or "
            f"weak. End with the JSON the instructions describe.")


def _lead_prompt(phase: str, proposals: list[Task]) -> str:
    lines = [f"- {t.id} (for {t.assigned_role}): {_one(t.title, 200)} :: {_one(t.detail, 600)}"
             for t in proposals]
    return "\n\n".join([
        f"The Quality Auditor proposes rework tasks for the {phase} gate. Decide each one.",
        "Proposals:\n" + _wrap("auditor_proposals", "\n".join(lines)),
        'Answer with the JSON {"decisions": [{"task_id": "T1", "accept": true, "reason": "..."}], '
        '"done": true} as the last thing in your message. Accept only what is worth doing now.',
    ])


# -------------------------------------------------------------------- output

def _lesson_line(case_name: str, phase: str, date: str, lesson: str) -> str:
    return f"- [{case_name} {phase} {date}] " + " ".join(lesson.split())[:_LESSON_MAX]


def _append(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def _checked_section(checks: list[CheckResult]) -> list[str]:
    out = ["## Checked", ""]
    for r in checks:
        if r.passed:
            out.append(f"- {r.check_id}: pass")
        else:
            out.append(f"- {r.check_id}: {len(r.issues)} issue(s)")
            out += [f"  - [{i.severity}] {_one(i.message)}" for i in r.issues]
    return out + [""]


def _rework_section(env: TeamEnv, decisions: list[tuple[str, bool, str]], notes: list[str]) -> list[str]:
    out = ["## Rework", ""]
    if not decisions:
        out.append("No rework tasks were proposed.")
    for tid, accepted, reason in decisions:
        try:
            t = env.board.get(tid)
            title, status, result = _one(t.title, 200), t.status, t.result
        except BoardError:
            title, status, result = "", "unknown", ""
        out.append(f"- {tid}: {'accepted' if accepted else 'declined'} (task status: {status})")
        body = f"title: {title}\nreason: {reason}" + (f"\nresult: {result}" if result else "")
        out += ["", _fence(body), ""]
    out += [f"- {_one(n)}" for n in notes]
    return out + [""]


def run_gate(env: TeamEnv, phase: str, inp: GateInput, dispatch: Callable[[Task], None],
             lessons_dir: Path | None = None) -> GateResult:
    if phase not in PHASES:
        raise ValueError(f"unknown phase: {phase!r}")
    notes: list[str] = []
    checks = run_checklist(env, phase, inp)
    env.ctx.checklist = render_checklist(checks)
    env.ctx.phase = phase

    assessment, lessons = "", []
    proposals: list[Task] = []
    if env.budget_ok():
        auditor = env.role("quality_auditor") or ROLES["quality_auditor"]
        run = env.run_role(auditor, _auditor_task(phase))
        assessment, lessons = _parse_auditor(run.result.final_text)
        if run.result.status != "done":
            notes.append(f"the Auditor run ended with status {run.result.status}"
                         + (f": {run.result.error}" if run.result.error else ""))
        for tid in run.toolbox.proposed_tasks:
            try:
                if env.board.get(tid).status == "proposed":
                    proposals.append(env.board.get(tid))
            except BoardError:
                continue
    else:
        notes.append("Auditor skipped: cost limit reached")

    accepted: list[str] = []
    declined: list[str] = []
    decided: list[tuple[str, bool, str]] = []
    if proposals:
        decisions: dict[str, tuple[bool, str]] = {}
        lead_by = "orchestrator"
        if env.budget_ok():
            lead = env.role("lead") or ROLES["lead"]
            instance, reply = env.ask(lead, _lead_prompt(phase, proposals))
            if instance.startswith("lead-"):
                lead_by = instance
            decisions = _parse_decisions(reply)
        for t in proposals:
            ok, reason = decisions.get(t.id, (False, "no decision from lead"))
            try:
                if ok:
                    env.board.accept(t.id, lead_by, reason)
                    accepted.append(t.id)
                else:
                    env.board.decline(t.id, lead_by, reason or "declined by lead")
                    declined.append(t.id)
            except BoardError as e:
                notes.append(f"task {t.id} could not be decided: {e}")
                continue
            decided.append((t.id, ok, reason if ok or reason else "declined by lead"))

    reworked: list[str] = []
    for tid in accepted:
        task = env.board.get(tid)
        reworked.append(tid)
        try:
            dispatch(task)
        except Exception as e:  # noqa: BLE001 - a failing dispatch blocks its task, never the gate
            msg = f"{type(e).__name__}: {e}"
            notes.append(f"dispatch of {tid} failed: {_one(msg)}")
            try:
                env.board.block(tid, msg[:_REASON_MAX])
            except BoardError:
                pass
    after = run_checklist(env, phase, inp) if reworked else checks
    open_issues = [i for r in after for i in r.issues]

    outputs: list[OutputFile] = []
    qa_dir = env.qa_dir or env.case.analysis_dir / "qa"
    notes_path = qa_dir / f"{phase}.md"
    text = "\n".join([
        f"# QA notes: {phase}", "",
        *_checked_section(checks),
        "## Auditor assessment", "",
        _fence(assessment) if assessment else "(no assessment)", "",
        *_rework_section(env, decided, notes),
        "## Open", "",
        *([f"- [{i.severity}] {i.check_id}: {_one(i.message)}" for i in open_issues] or ["Nothing open."]),
        "",
    ])
    try:
        qa_dir.mkdir(parents=True, exist_ok=True)
        notes_path.write_text(text, encoding="utf-8", newline="\n")
        outputs.append(describe_file(notes_path, "md"))
        if lessons:
            date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            lines = [_lesson_line(env.case.dir.name, phase, date, x) for x in lessons]
            targets = [env.case.reports_dir / "lessons-learned.md"]
            if lessons_dir is not None:
                targets.append(Path(lessons_dir) / "pending.md")
            for p in targets:
                _append(p, lines)
                outputs.append(describe_file(p, "md"))
    except OSError as e:
        env.notes.append(f"gate {phase}: could not write QA notes: {e}")
    if env.activity is not None and outputs:
        env.activity.event(phase, "artifact_written", "system:team", "qa_notes", outputs=outputs)
    env.records.note("gate", phase=phase, accepted=accepted, declined=declined,
                     open=[f"{i.check_id}: {_one(i.message, 120)}" for i in open_issues])
    return GateResult(phase, checks, after, assessment, accepted, declined, reworked, open_issues,
                      notes_path, lessons, outputs)
