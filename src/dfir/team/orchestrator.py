"""Team orchestrator: the case lifecycle from identification to the team summary (design §4.2).

identification (Evidence Officer) -> gates identification / preservation / examination ->
planning meeting -> analysis rounds (tasks, debates, Lead review) -> correlation -> case
conference -> gate analysis -> Lead executive summary -> summary.md. Sequential; every phase
is wrapped so a failure is noted and the run still reaches its summary.
"""
from __future__ import annotations

import re
import traceback
from pathlib import Path
from typing import Any, Callable

from dfir.activity import describe_file, new_run_id
from dfir.agents.lead import PREFACE, _c, _evidence, _existing_findings, _fence, _overview, _processing
from dfir.agents.loop import AgentResult
from dfir.agents.tools import _table, _wrap
from dfir.case import Case
from dfir.intake.manifest import Manifest
from dfir.pipeline.runner import StepRecord
from dfir.settings import Settings
from dfir.team.board import BoardError, TaskBoard
from dfir.team.budget import Budget
from dfir.team.config import TeamSettings
from dfir.team.deliberation import (DebateOutcome, _outcomes_table, case_conference, existing_findings_block,
                                    planning_meeting, proposal_from_db, run_debate)
from dfir.team.env import RoleRun, TeamEnv
from dfir.team.gates import GateInput, GateResult, _one, _parse_decisions, _tail, run_gate
from dfir.team.models import TeamModels
from dfir.team.parse import parse_json_object
from dfir.team.records import Task, TeamRecords
from dfir.team.research import ResearchGate, case_entities
from dfir.team.roles import OTHER, family_of, plan_roster
from dfir.team.skills import SkillLibrary
from dfir.team.toolbox import AWAITING_DEBATE, TeamContext

UNAVAILABLE = "not available in this version"
COST = "cost limit reached"
_RESULT_MAX = 2000
_ROUND_RESULT_MAX = 500
_GATE_PHASES = ("identification", "preservation", "examination")


# ------------------------------------------------------------ lead watcher

class _WatchedConversation:
    def __init__(self, inner, owner: "_LeadWatch"):
        self._inner, self._owner = inner, owner

    def step(self, user_text=None, tool_results=None):
        turn = self._inner.step(user_text=user_text, tool_results=tool_results)
        self._owner.returned += 1
        return turn

    def __getattr__(self, name: str):  # model_name, seed, drain_notes, ...
        return getattr(self._inner, name)


class _WatchedModel:
    def __init__(self, inner, owner: "_LeadWatch"):
        self._inner, self._owner = inner, owner
        self.name = inner.name

    def start(self, system, tools):
        return _WatchedConversation(self._inner.start(system, tools), self._owner)


class _LeadWatch:
    """TeamModels proxy counting Lead model calls attempted and returned (for ``model_error``)."""

    def __init__(self, models: TeamModels):
        self._models = models
        self.attempted = 0
        self.returned = 0

    def model(self, role: str):
        if role != "lead":
            return self._models.model(role)
        self.attempted += 1
        return _WatchedModel(self._models.model(role), self)

    def voters(self, role: str):
        return self._models.voters(role)

    def prices(self):
        return self._models.prices()

    def __getattr__(self, name: str):  # anything else a TeamModels implementation offers
        return getattr(self._models, name)


# ------------------------------------------------------------ orchestrator

def _task_text(t: Task, brief: str, hypotheses: list[str], existing: str) -> str:
    """A dispatched task's first message. The title and detail may come from any role (a proposal
    the Lead accepted, an Auditor rework task), so they are wrapped as untrusted text."""
    hyp = "\n".join(hypotheses) or "(none)"
    return (f"Task {t.id} from {_c(t.created_by)}:\n"
            + _wrap("task", f"{t.title}\n\n{t.detail}")
            + "\n\n## Case brief\n" + (_fence(brief) if brief.strip() else "(no brief)")
            + "\n\n## Hypotheses\n" + _fence(hyp)
            + "\n\n" + PREFACE + "\n\n" + existing_findings_block(existing)
            + "\n\nWork through your tools. Propose findings with propose_finding (cite only event ids "
              "from tool output) and follow-up work with propose_task. Do not propose a finding that "
              "repeats an existing one. End with a short summary of what you did and found.")


class _Run:
    def __init__(self, env: TeamEnv, manifest: Manifest, step_records: list[StepRecord], brief: str,
                 lessons_dir: Path | None, first_new_finding: int, existing: str = "(none yet)"):
        self.env, self.manifest = env, manifest
        self.first_new_finding = first_new_finding  # findings with id >= this were created by this run
        self.step_records, self.brief, self.lessons_dir = step_records, brief, lessons_dir
        self.existing = existing  # earlier runs' non-rejected findings, shown so they are not re-proposed
        self.story = ""
        self.hypotheses: list[str] = []
        self.outcomes: list[DebateOutcome] = []
        self.proposed: list[int] = []
        self.undebated: dict[int, str] = {}
        self.unreviewed: list[tuple[int, str, str]] = []
        self.failures: list[str] = []
        self.gates: dict[str, GateResult | None] = {}
        self.round_tasks: list[str] = []

    # ---------------------------------------------------------------- utils
    def failed(self, what: str, e: BaseException) -> None:
        msg = f"{what} failed: {type(e).__name__}: {_one(e)}"
        self.failures.append(msg)
        self.env.notes.append(msg)
        self.env.records.note("phase_failed", what=what, error=f"{type(e).__name__}: {e}",
                              traceback=traceback.format_exc())

    def phase(self, what: str, fn: Callable[[], Any], default: Any = None) -> Any:
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - one failing phase is noted; the run goes on to its summary
            self.failed(what, e)
            return default

    # ------------------------------------------------------- work & debates
    def debate_proposals(self, run: RoleRun) -> None:
        for fid in run.toolbox.proposed_findings:
            if fid in self.proposed:
                continue
            self.proposed.append(fid)
            if not self.env.budget_ok():
                self.undebated[fid] = COST
                continue
            try:
                p = proposal_from_db(self.env.con, fid, run.instance, run.role, run.toolbox.skills_used)
                self.outcomes.append(run_debate(self.env, p))
            except Exception as e:  # noqa: BLE001 - noted; the finding ends unreviewed
                self.failed(f"debate of F{fid}", e)
                self.undebated[fid] = f"debate failed: {type(e).__name__}: {_one(e, 200)}"

    def dispatch(self, task: Task) -> None:
        env = self.env
        role = env.role(task.assigned_role)
        if role is None or role.base == "examiner":
            env.board.block(task.id, UNAVAILABLE)
            return
        if not env.budget_ok():
            env.board.block(task.id, COST)
            return
        env.board.start(task.id)
        self.round_tasks.append(task.id)
        run = env.run_role(role, _task_text(task, self.brief, self.hypotheses, self.existing))
        try:
            self.debate_proposals(run)
        finally:
            if run.result.status == "done":
                env.board.complete(task.id, run.result.final_text[:_RESULT_MAX])
            else:
                env.board.block(task.id, f"role run ended with status {run.result.status}"
                                + (f": {_one(run.result.error, 300)}" if run.result.error else ""))

    def rework(self, task: Task) -> None:
        """Gate dispatch: a failure counts toward the run status; run_gate still blocks the task."""
        try:
            self.dispatch(task)
        except Exception as e:  # noqa: BLE001 - noted here, re-raised for run_gate to block the task
            self.failed(f"rework task {task.id}", e)
            raise

    def gate(self, phase: str) -> None:
        inp = GateInput(self.manifest, self.step_records, self.brief, list(self.hypotheses),
                        self.outcomes)
        self.gates[phase] = self.phase(f"gate {phase}", lambda: run_gate(
            self.env, phase, inp, self.rework, lessons_dir=self.lessons_dir))

    # --------------------------------------------------------------- phases
    def identification(self) -> None:
        env = self.env
        env.ctx.phase = "identification"
        eo = env.role("evidence_officer")
        if eo is not None and env.budget_ok():
            env.run_role(eo, "Identification and preservation: review the evidence register "
                             "(evidence_register), the processing results (step_results) and the case "
                             "overview. Report which items are identified, hashed and processed, and what "
                             "the evidence can and cannot answer. Propose a task with propose_task for "
                             "anything that is missing. End with a short summary.")

    def planning(self) -> None:
        env = self.env
        env.ctx.phase = "analysis"
        if not env.budget_ok():
            env.records.note("planning_skipped", reason=COST)
            return
        plan = planning_meeting(env, self.brief, env.ctx.overview, self.existing)
        self.hypotheses = list(plan.hypotheses)

    def lead_review(self, n: int) -> bool:
        env = self.env
        lead = env.role("lead")
        if lead is None or not env.budget_ok():
            return False
        tasks = [env.board.get(t) for t in self.round_tasks]
        proposed = env.board.list(status="proposed")
        done_rows = [(t.id, t.assigned_role, t.status, _one(t.result or t.reason, _ROUND_RESULT_MAX))
                     for t in tasks]
        prop_lines = [f"- {t.id} (for {t.assigned_role}, by {t.created_by}): {_one(t.title, 200)} :: "
                      f"{_one(t.detail, 600)}" for t in proposed]
        prompt = "\n\n".join([
            f"Analysis round {n} review. Decide each proposed task (decide_task, or in the JSON), create "
            "follow-up tasks with create_task where the hypotheses need more work, and set done to true "
            "when the investigation is complete.",
            PREFACE,
            "## Tasks worked this round\n" + _wrap("round_tasks", _table(
                ["task", "role", "status", "result"], done_rows)),
            "## Debate outcomes so far\n" + _wrap("outcomes", _outcomes_table(self.outcomes)),
            "## Proposed tasks awaiting your decision\n"
            + _wrap("proposed_tasks", "\n".join(prop_lines) or "(none)"),
            'Answer with the JSON {"decisions": [{"task_id": "T1", "accept": true, "reason": "..."}], '
            '"done": false} as the last thing in your message.',
        ])
        run = env.run_role(lead, prompt)
        text = run.result.final_text or ""
        by = run.instance
        for tid, (accept, reason) in _parse_decisions(text).items():
            try:
                if env.board.get(tid).status != "proposed":
                    continue
                if accept:
                    env.board.accept(tid, by, reason)
                else:
                    env.board.decline(tid, by, reason or "declined by lead")
            except BoardError as e:
                env.records.note("lead_decision_ignored", task_id=tid, error=str(e))
        obj = parse_json_object(_tail(text), ("done",))
        return bool(obj) and obj.get("done") is True

    def analysis(self) -> None:
        env = self.env
        env.ctx.phase = "analysis"
        why = f"max_rounds ({env.team.max_rounds}) reached"
        for n in range(1, env.team.max_rounds + 1):
            if not env.budget_ok():
                why = COST
                break
            open_tasks = env.board.list(status="open")
            if not open_tasks:
                break
            env.records.note("analysis_round", round=n, tasks=[t.id for t in open_tasks])
            self.round_tasks = []
            for t in open_tasks:
                self.phase(f"task {t.id}", lambda t=t: self.dispatch(t))
            if self.phase(f"lead review of round {n}", lambda: self.lead_review(n), default=False):
                why = "the Lead declared the analysis done"
                break
        left = env.board.list(status="open")
        if left:
            env.notes.append(f"{len(left)} open task(s) not run ({why}): " + ", ".join(t.id for t in left))

    def correlation(self) -> None:
        env = self.env
        ca = env.role("correlation_analyst")
        # specialist-other's findings have no reliable family: they never make a correlation (see plan_roster)
        fams = {o.family for o in self.outcomes if o.outcome == "supported" and o.family and o.family != OTHER}
        if ca is None or len(fams) < 2 or not env.budget_ok():
            return
        supported = [o for o in self.outcomes if o.outcome == "supported"]
        run = env.run_role(ca, "Correlation: build the cross-family story from the supported findings "
                               "below and the underlying events. Propose a correlation finding with "
                               "propose_finding for each link that spans at least two families, citing "
                               "events from each family. End with a short summary.\n\n" + PREFACE
                               + "\n\n## Supported findings\n" + _wrap("outcomes", _outcomes_table(supported)))
        self.debate_proposals(run)

    def conference(self) -> None:
        if not self.env.budget_ok():
            self.env.records.note("conference_skipped", reason=COST)
            return
        self.story = case_conference(self.env, self.outcomes).story

    def executive_summary(self) -> str:
        """Design §11.5: contested findings are never in the executive summary; the Lead sees only
        the supported ones (contested findings have their own summary section)."""
        env = self.env
        lead = env.role("lead")
        if lead is None or not env.budget_ok():
            return ""
        sup = [(f"F{o.finding_id}", o.title, o.confidence, o.basis) for o in self.outcomes
               if o.outcome == "supported"]
        prompt = "\n\n".join([
            "Executive summary: write the executive summary of the case for the report, from the team's "
            "supported findings below only. State what happened and how confident the team is. Findings "
            "that were contested, refuted or rejected are reported elsewhere: do not mention them. "
            "Plain prose, no JSON.",
            "## Case brief\n" + (_fence(self.brief) if self.brief.strip() else "(no brief)"),
            PREFACE,
            "## Supported findings\n" + _wrap("supported", _table(["finding", "title", "confidence", "basis"],
                                                                  sup)),
        ])
        _, text = env.ask(lead, prompt)
        return text.strip()

    # ---------------------------------------------------------------- end
    def sweep_undebated(self) -> None:
        """Proposals are written 'unreviewed' ("awaiting team debate") and only a supporting debate
        makes them 'draft', so the verifier never promotes an undebated proposal even when this
        sweep does not run (a killed run). The sweep gives each of this run's proposals that no
        debate decided its reason, for the summary and the records. This includes proposals made
        outside a dispatched task (a witness or proposer-answer run inside a debate)."""
        rows = self.env.con.execute("SELECT id, title FROM findings WHERE status = 'unreviewed' "
                                    "AND verify_note = ? AND id >= ? ORDER BY id",
                                    [AWAITING_DEBATE, self.first_new_finding]).fetchall()
        for fid, title in rows:
            if fid in self.undebated:
                reason = self.undebated[fid]
            elif fid in self.proposed:
                reason = "the run ended before its debate"
            else:
                reason = "proposed outside a debated task"
            self.env.con.execute("UPDATE findings SET status = 'unreviewed', verify_note = ? WHERE id = ?",
                                 [f"not debated: {reason}", fid])
            self.env.records.note("finding_unreviewed", finding_id=fid, reason=reason)
            self.unreviewed.append((fid, title or "", reason))

    def undecided_tasks(self) -> None:
        """Proposed tasks no one decided (the loop ended before a Lead review saw them)."""
        left = self.env.board.list(status="proposed")
        if left:
            self.env.notes.append(f"{len(left)} proposed task(s) never decided: " + "; ".join(
                f"{t.id} (for {t.assigned_role}, by {t.created_by}): {_one(t.title, 120)}" for t in left))

    def spend(self) -> None:
        self.env.records.note("spend", per_instance=self.env.budget.per_instance(),
                              totals=self.env.budget.totals())

    def role_failures(self) -> None:
        for n in self.env.records.notes("role_run"):
            if n.get("status") != "done":
                msg = f"role run {n.get('instance')} ended with status {n.get('status')}" + (
                    f": {_one(n.get('error'), 300)}" if n.get("error") else "")
                self.failures.append(msg)
                self.env.notes.append(msg)
        for n in self.env.records.notes("ask_failed"):
            msg = f"call {n.get('instance')} failed: {_one(n.get('error'), 300)}"
            self.failures.append(msg)
            self.env.notes.append(msg)

    def lead_error(self) -> str:
        errs = [n.get("error") for n in self.env.records.notes("ask_failed") if n.get("role") == "lead"]
        errs += [n.get("error") for n in self.env.records.notes("role_run")
                 if n.get("role") == "lead" and n.get("error")]
        return "no Lead model call succeeded" + (f": {_one(errs[0], 300)}" if errs else "")


# ----------------------------------------------------------------- summary

def _rel(case: Case, p: Path) -> str:
    """Case-relative path of a written file, or "-" when it was not written."""
    if not p.is_file():
        return "-"
    try:
        return p.resolve().relative_to(case.dir.resolve()).as_posix()
    except ValueError:
        return _c(p)


def _spend_by_role(per_instance: dict[str, dict]) -> dict[str, tuple[int, int, float, bool]]:
    """role -> (calls, tokens, usd, priced), from instance ids like ``specialist-edr-2``."""
    out: dict[str, list] = {}
    for inst, rec in sorted(per_instance.items()):
        role = inst.rsplit("-", 1)[0] if re.search(r"-\d+$", inst) else inst
        agg = out.setdefault(role, [0, 0, 0.0, False])
        agg[0] += 1
        agg[1] += int(rec.get("tokens") or 0)
        agg[2] += float(rec.get("usd") or 0.0)
        agg[3] = agg[3] or bool(rec.get("priced"))
    return {k: (v[0], v[1], v[2], v[3]) for k, v in out.items()}


def _render(r: _Run, exec_text: str) -> str:
    env = r.env
    out = ["# Team summary", "", "## Executive summary", ""]
    out += [_fence(exec_text) if exec_text else "_No executive summary was produced by the Lead._", ""]
    out += ["## Case story", "", "The Lead's cross-family story from the case conference.", ""]
    out += [_fence(r.story.strip()) if r.story.strip() else "_No case story was produced._", ""]

    out += ["## Team", "", "Roster: " + ", ".join(x.name for x in env.roster), ""]
    runs = env.records.notes("role_run")
    out.append(_table(["instance", "role", "status", "steps"],
                      [(n.get("instance"), n.get("role"), n.get("status"), n.get("steps")) for n in runs])
               if runs else "No role runs.")
    others = sorted(set(env.budget.per_instance()) - {n.get("instance") for n in runs})
    out += ["", f"Tool-less calls (meetings, votes): {len(others)}", ""]

    out += ["## Decisions", ""]
    if r.outcomes:
        out += ["| finding | title | outcome | confidence | basis | proposed_by | confirmed_by |",
                "|---|---|---|---|---|---|---|"]
        out += [f"| F{o.finding_id} | {_c(o.title)} | {o.outcome} | {o.confidence or '-'} | {_c(o.basis)} | "
                f"{_c(o.proposed_by)} | {_c(', '.join(o.confirmed_by)) or '-'} |" for o in r.outcomes]
    else:
        out.append("No finding was decided.")
    out.append("")

    out += ["## Unreviewed findings", ""]
    if r.unreviewed:
        out += ["Proposed but never debated; kept out of the report (status unreviewed).", "",
                "| finding | title | reason |", "|---|---|---|"]
        out += [f"| F{fid} | {_c(title)} | {_c(reason)} |" for fid, title, reason in r.unreviewed]
    else:
        out.append("None.")
    out.append("")

    out += ["## Contested findings", ""]
    contested = [o for o in r.outcomes if o.outcome == "contested"]
    for o in contested:
        out.append(f"- F{o.finding_id}: {_c(o.title)} ({_c(o.basis)})")
        pos = "\n".join(f"{p.get('role')} {p.get('instance')} ({p.get('position')}): {p.get('argument')}"
                        for p in o.positions) or "(no positions recorded)"
        out += ["", _fence(pos), ""]
    if not contested:
        out += ["None.", ""]

    out += ["## Quality gates", "", "| phase | open issues | QA notes |", "|---|---|---|"]
    for phase in (*_GATE_PHASES, "analysis"):
        g = r.gates.get(phase)
        if g is None:
            out.append(f"| {phase} | {'failed' if phase in r.gates else 'not run'} | - |")
        else:
            out.append(f"| {phase} | {len(g.open_issues)} | {_rel(env.case, g.notes_path)} |")
    out.append("")

    t = env.budget.totals()
    usd = f"${t['usd']:.2f}" if t["priced"] else "not priced (no model prices configured)"
    out += ["## Spend", "", f"- Tokens: {t['tokens']} (limit {env.team.token_limit})",
            f"- Cost: {usd} (limit ${env.team.cost_limit_usd:.2f})", ""]
    per_role = _spend_by_role(env.budget.per_instance())
    if per_role:
        out += ["| role | calls | tokens | cost |", "|---|---|---|---|"]
        out += [f"| {_c(role)} | {n} | {tok} | {f'${usd_:.2f}' if priced else '-'} |"
                for role, (n, tok, usd_, priced) in per_role.items()]
        out.append("")

    out += ["## Limitations", ""]
    out += [_fence("\n".join(f"- {n}" for n in env.notes)) if env.notes else "None.", ""]
    return "\n".join(out)


# --------------------------------------------------------------------- run

def run_team(case: Case, manifest: Manifest, step_records: list[StepRecord], con, models: TeamModels,
             settings: Settings, *, round: int = 1, activity=None,
             lessons_dir: Path | None = None) -> AgentResult:
    team = TeamSettings.from_settings(settings)
    run_id = _run_id(case, activity)
    team_dir = case.agents_dir / "team" / run_id
    records = TeamRecords(team_dir / "records", activity)
    first_new = 1 + (con.execute("SELECT coalesce(max(id), 0) FROM findings").fetchone()[0] or 0)
    existing = _existing_findings(con)  # before this run proposes anything
    counts: dict[str, int] = {}
    for f, n in con.execute("SELECT family, count(*) FROM events GROUP BY family").fetchall():
        key = family_of(f)  # NULL, 'other' and unknown families: specialist-other
        counts[key] = counts.get(key, 0) + int(n)
    roster = plan_roster(counts)
    records.note("roster", run_id=run_id, roles=[r.name for r in roster], family_counts=counts)
    skills = SkillLibrary.load(team.skills_dir)
    board = TaskBoard(records)
    ctx = TeamContext(board, records, skills, [r.name for r in roster],
                      research=ResearchGate(team.research_policy, case_entities(con, manifest),
                                            activity=activity, records=records),
                      overview=_overview(con), register=_evidence(manifest), steps=_processing(step_records))
    watch = _LeadWatch(models)
    env = TeamEnv(con, case, settings, team, watch, records, board,
                  Budget(team.token_limit, team.cost_limit_usd, models.prices()), ctx, roster,
                  activity=activity, round=round, team_dir=team_dir,
                  qa_dir=case.analysis_dir / "qa" / run_id)
    for p in skills.problems:
        records.note("skill_problem", problem=p)
        env.notes.append(f"skill problem: {p}")

    r = _Run(env, manifest, step_records, case.brief(), lessons_dir, first_new, existing)
    exec_text = ""
    try:
        r.phase("identification", r.identification)
        for phase in _GATE_PHASES:
            r.gate(phase)
        r.phase("planning meeting", r.planning)
        r.phase("analysis rounds", r.analysis)
        r.phase("correlation", r.correlation)
        r.phase("case conference", r.conference)
        env.ctx.phase = "analysis"
        r.gate("analysis")
        exec_text = r.phase("executive summary", r.executive_summary, default="") or ""
    finally:  # no draft of this run may stay undebated, whatever happened above
        r.phase("unreviewed sweep", r.sweep_undebated)
    r.role_failures()
    r.undecided_tasks()
    r.phase("spend record", r.spend)
    if env.budget.exhausted():
        env.budget_ok()  # records the "cost limit reached" limitation

    if watch.attempted and not watch.returned:
        status, error = "model_error", r.lead_error()
    elif env.budget.exhausted() or r.failures:
        status = "max_steps"
        error = "; ".join(([COST] if env.budget.exhausted() else [])
                          + ([f"{len(r.failures)} team failure(s), see the team summary"] if r.failures else []))
    else:
        status, error = "done", ""

    text = _render(r, exec_text)
    summary = team_dir / "summary.md"
    try:
        summary.parent.mkdir(parents=True, exist_ok=True)
        summary.write_text(text, encoding="utf-8", newline="\n")
        if activity is not None:
            activity.event("analysis", "artifact_written", "system:team", "summary",
                           outputs=[describe_file(summary, "md")])
    except OSError as e:
        records.note("summary_failed", error=str(e))
        if status == "done":
            status, error = "max_steps", f"team summary not written: {e}"
    steps = sum(int(n.get("steps") or 0) for n in records.notes("role_run"))
    for what, fn in (("team records", records.finalize), ("agent transcripts", env.declare_transcripts)):
        try:
            fn()
        except OSError as e:  # the run result still stands; say what could not be declared
            msg = f"{what} not declared: {e}"
            status = "max_steps" if status == "done" else status
            error = f"{error}; {msg}" if error else msg
    return AgentResult(status, text, steps, error)


def _run_id(case: Case, activity) -> str:
    """This run's folder name: the activity run id (else a UTC timestamp), unique under agents/team."""
    base = getattr(activity, "run_id", None) if activity is not None else None
    taken = {p.name for d in (case.agents_dir / "team", case.analysis_dir / "qa") if d.is_dir()
             for p in d.iterdir()}
    if not base:
        return new_run_id(taken)
    base = re.sub(r"[^A-Za-z0-9_-]", "_", str(base))
    n, rid = 2, base
    while rid in taken:
        rid, n = f"{base}-{n}", n + 1
    return rid
