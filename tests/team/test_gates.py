import hashlib
import json
from pathlib import Path

import pytest

from dfir.activity import ActivityLog
from dfir.case import Case
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.llm.fake import FunctionModel
from dfir.llm.types import ToolCall, Turn
from dfir.pipeline.runner import StepRecord
from dfir.settings import Settings
from dfir.store.loader import load_rows
from dfir.store.schema import open_agent_store, open_store
from dfir.team import gates
from dfir.team.board import TaskBoard
from dfir.team.budget import Budget
from dfir.team.config import TeamSettings
from dfir.team.deliberation import DebateOutcome
from dfir.team.env import TeamEnv
from dfir.team.gates import CHECKS, PHASES, GateInput, run_checklist, run_gate
from dfir.team.models import StaticModels
from dfir.team.records import TeamRecords
from dfir.team.roles import ROLES, specialist
from dfir.team.skills import SkillLibrary
from dfir.team.toolbox import TeamContext, TeamToolBox

USAGE = {"input_tokens": 10, "output_tokens": 5}


@pytest.fixture
def case(tmp_path):
    return Case.open(tmp_path, "c1")


def _load(case, rows):
    c = open_store(case.db_path)
    f = case.dir / "rows.jsonl"
    f.write_text("\n".join(json.dumps({"kind": "event", "ts_utc": ts, "artifact": "evtx", "host": "WS01",
                                       "user": "alice", "message": f"event at {ts}"}) for ts, _ in rows))
    load_rows(c, f, "E001", "test")
    for i, (_, fam) in enumerate(rows, start=1):
        c.execute("UPDATE events SET family = ? WHERE id = ?", [fam, i])
    c.close()
    return open_agent_store(case.db_path)


@pytest.fixture
def con(case):
    con = _load(case, [("2024-03-01T10:00:00Z", "eventlogs"), ("2024-03-01T10:05:00Z", "eventlogs")])
    yield con
    con.close()


def _env(case, con, models=None, token_limit=5_000_000, activity=None):
    rec = TeamRecords(case.dir / "team")
    roster = [ROLES["lead"], ROLES["quality_auditor"], specialist("eventlogs"), specialist("edr")]
    ctx = TeamContext(TaskBoard(rec), rec, SkillLibrary.load(), [r.name for r in roster])
    return TeamEnv(con, case, Settings(workers=1, tools={}), TeamSettings(), models or StaticModels(),
                   rec, ctx.board, Budget(token_limit, 25.0, {}), ctx, roster, activity=activity)


def _inp(items=(), steps=(), brief="Find the intrusion.", hypotheses=(), outcomes=(), report_text=None):
    return GateInput(Manifest(list(items)), list(steps), brief, list(hypotheses), list(outcomes), report_text)


def _item(eid="E001", **kw):
    return EvidenceItem(eid, Path(f"{eid}.bin"), **kw)


def _issues(env, phase, inp, check_id):
    res = {r.check_id: r for r in run_checklist(env, phase, inp)}
    return res[check_id].issues


def _outcome(fid=1, outcome="supported", confidence="high", title="Logon from external address"):
    return DebateOutcome(fid, title, outcome, confidence if outcome == "supported" else None, "3/3",
                         "D1", "specialist-eventlogs-1", "eventlogs", [], [], [], "")


def _finding(con, confidence="high", event_ids=(1,), title="Logon from external address"):
    return con.execute(
        "INSERT INTO findings(agent, title, severity, confidence, narrative, event_ids, status, round) "
        "VALUES ('specialist-eventlogs-1', ?, 'medium', ?, 'n', ?, 'draft', 1) RETURNING id",
        [title, confidence, list(event_ids)]).fetchone()[0]


# --------------------------------------------------------------- the checks

def test_check_table_is_exactly_the_specified_ids():
    assert PHASES == ("identification", "preservation", "examination", "analysis", "reporting")
    assert {p: [c[0] for c in CHECKS[p]] for p in PHASES} == {
        "identification": ["unidentified_items", "missing_host", "unknown_timezone", "no_brief"],
        "preservation": ["missing_hash", "acquisition_mismatch", "encrypted_items"],
        "examination": ["failed_steps", "skipped_steps", "unexamined_evidence", "no_events"],
        "analysis": ["untested_hypotheses", "families_without_work", "open_tasks", "timeline_gaps",
                     "no_findings"],
        "reporting": ["uncited_supported", "confidence_mismatch", "contested_missing"]}


@pytest.mark.parametrize("phase, check_id, bad, good", [
    ("identification", "unidentified_items", {"kind": "unknown"}, {"kind": "evtx"}),
    ("identification", "unidentified_items", {"kind": "log_source", "log_status": "tentative"},
     {"kind": "log_source", "log_status": "identified"}),
    ("identification", "missing_host", {"kind": "ewf"}, {"kind": "ewf", "host": "WS01"}),
    ("identification", "missing_host", {"kind": "raw_disk"}, {"kind": "evtx"}),
    ("identification", "unknown_timezone", {"log_naive_ts": True}, {"log_naive_ts": True, "log_tz": "UTC"}),
    ("preservation", "missing_hash", {}, {"sha256": "ab" * 32}),
    ("preservation", "acquisition_mismatch", {"acquisition_match": "mismatch"},
     {"acquisition_match": "match"}),
    ("preservation", "encrypted_items", {"encrypted": True}, {"encrypted": False}),
    ("examination", "unexamined_evidence", {"status": "pending"}, {"status": "unsupported"}),
])
def test_item_checks_fire_and_stay_quiet(case, con, phase, check_id, bad, good):
    env = _env(case, con)
    fired = _issues(env, phase, _inp([_item(**bad)]), check_id)
    assert fired and fired[0].check_id == check_id and "E001" in fired[0].message
    assert _issues(env, phase, _inp([_item(**good)]), check_id) == []


def test_unexamined_evidence_quiet_when_a_step_ran_and_for_merged(case, con):
    env = _env(case, con)
    inp = _inp([_item("E001", status="pending"), _item("E002", status="merged")],
               [StepRecord("E001", "s1", "done")])
    assert _issues(env, "examination", inp, "unexamined_evidence") == []


def test_unexamined_evidence_ignores_items_with_nothing_to_process(case, con):
    env = _env(case, con)
    items = [_item(f"E00{n}", status=s) for n, s in enumerate(("attached", "listed", "unpacked"), start=1)]
    assert _issues(env, "examination", _inp(items), "unexamined_evidence") == []


def test_no_brief(case, con):
    env = _env(case, con)
    assert _issues(env, "identification", _inp(brief="  "), "no_brief")[0].check_id == "no_brief"
    assert _issues(env, "identification", _inp(), "no_brief") == []


def test_failed_and_skipped_steps(case, con):
    env = _env(case, con)
    steps = [StepRecord("E001", "s1", "failed", ["boom"]), StepRecord("E001", "s2", "partial"),
             StepRecord("E001", "s3", "skipped"), StepRecord("E001", "s4", "done")]
    failed = _issues(env, "examination", _inp(steps=steps), "failed_steps")
    assert [i.message.split(":")[0] for i in failed] == ["E001 step s1", "E001 step s2"]
    assert len(_issues(env, "examination", _inp(steps=steps), "skipped_steps")) == 1
    quiet = _inp(steps=[StepRecord("E001", "s4", "done")])
    assert _issues(env, "examination", quiet, "failed_steps") == []
    assert _issues(env, "examination", quiet, "skipped_steps") == []


def test_no_events(case):
    con = _load(case, [])
    try:
        env = _env(case, con)
        assert _issues(env, "examination", _inp(steps=[StepRecord("E001", "s1", "done")]), "no_events")
        assert _issues(env, "examination", _inp(), "no_events") == []
    finally:
        con.close()


def test_no_events_quiet_with_events(case, con):
    env = _env(case, con)
    assert _issues(env, "examination", _inp(steps=[StepRecord("E001", "s1", "done")]), "no_events") == []


def test_untested_hypotheses(case, con):
    env = _env(case, con)
    env.board.create("analysis", "Test H1 against the logs", "look", "specialist-eventlogs", "lead-1")
    env.board.create("analysis", "Something", "also check H10 later", "specialist-eventlogs", "lead-1")
    inp = _inp(hypotheses=["H1: attacker used RDP", "H2: data was staged", "third without label"])
    msgs = [i.message for i in _issues(env, "analysis", inp, "untested_hypotheses")]
    assert len(msgs) == 2 and msgs[0].startswith("H2 ") and msgs[1].startswith("H3 ")
    assert _issues(env, "analysis", _inp(hypotheses=["H1: x"]), "untested_hypotheses") == []


def test_families_without_work(case):
    con = _load(case, [("2024-03-01T10:00:00Z", "eventlogs"), ("2024-03-01T10:01:00Z", "edr")])
    try:
        env = _env(case, con)
        t = env.board.create("analysis", "t", "d", "specialist-eventlogs", "lead-1")
        env.board.start(t.id)
        env.board.complete(t.id, "ok")
        issues = _issues(env, "analysis", _inp(), "families_without_work")
        assert len(issues) == 1 and "edr" in issues[0].message
        t2 = env.board.create("analysis", "t", "d", "specialist-edr", "lead-1")
        env.board.start(t2.id)
        env.board.complete(t2.id, "ok")
        assert _issues(env, "analysis", _inp(), "families_without_work") == []
    finally:
        con.close()


def test_families_without_work_maps_uncategorised_to_other(case):
    con = _load(case, [("2024-03-01T10:00:00Z", None), ("2024-03-01T10:01:00Z", "mystery"),
                       ("2024-03-01T10:02:00Z", "other")])
    try:
        env = _env(case, con)
        issues = _issues(env, "analysis", _inp(), "families_without_work")
        assert len(issues) == 1 and "specialist-other" in issues[0].message
        assert "specialist-mystery" not in issues[0].message and "specialist-None" not in issues[0].message
        t = env.board.create("analysis", "t", "d", "specialist-other", "lead-1")
        env.board.start(t.id)
        env.board.complete(t.id, "ok")
        assert _issues(env, "analysis", _inp(), "families_without_work") == []
    finally:
        con.close()


def test_open_tasks(case, con):
    env = _env(case, con)
    a = env.board.create("analysis", "open one", "d", "specialist-eventlogs", "lead-1")
    b = env.board.create("analysis", "working one", "d", "specialist-eventlogs", "lead-1")
    env.board.start(b.id)
    c = env.board.create("analysis", "done one", "d", "specialist-eventlogs", "lead-1")
    env.board.start(c.id)
    env.board.complete(c.id, "ok")
    ids = [i.message.split()[0] for i in _issues(env, "analysis", _inp(), "open_tasks")]
    assert ids == [a.id, b.id]
    env.board.start(a.id)
    env.board.complete(a.id, "ok")
    env.board.complete(b.id, "ok")
    assert _issues(env, "analysis", _inp(), "open_tasks") == []


def test_timeline_gaps(case):
    rows = [(f"2024-03-{d:02d}T10:00:00Z", "eventlogs") for d in (1, 3, 5, 7, 9, 11, 13)]
    con = _load(case, rows)
    try:
        env = _env(case, con)
        issues = _issues(env, "analysis", _inp(), "timeline_gaps")
        assert len(issues) == 1 and issues[0].severity == "low"
        assert issues[0].message.startswith("6 gap(s)") and issues[0].message.count(" to ") == 5
    finally:
        con.close()


def test_timeline_gaps_quiet(case, con):
    assert _issues(_env(case, con), "analysis", _inp(), "timeline_gaps") == []


def test_no_findings(case, con):
    env = _env(case, con)
    assert _issues(env, "analysis", _inp(), "no_findings")
    assert _issues(env, "analysis", _inp(outcomes=[_outcome(outcome="rejected")]), "no_findings")
    assert _issues(env, "analysis", _inp(outcomes=[_outcome()]), "no_findings") == []
    assert _issues(env, "analysis", _inp(outcomes=[_outcome(outcome="contested")]), "no_findings") == []


def test_no_findings_quiet_without_events(case):
    con = _load(case, [])
    try:
        assert _issues(_env(case, con), "analysis", _inp(), "no_findings") == []
    finally:
        con.close()


def test_uncited_supported(case, con):
    env = _env(case, con)
    f1 = _finding(con, event_ids=())
    f2 = _finding(con, event_ids=(1,))
    inp = _inp(outcomes=[_outcome(f1), _outcome(f2), _outcome(99), _outcome(f1, "refuted")])
    msgs = [i.message for i in _issues(env, "reporting", inp, "uncited_supported")]
    assert msgs and all(f"F{f2}" not in m for m in msgs)
    assert {m.split()[0] for m in msgs} == {f"F{f1}", "F99"}


def test_confidence_mismatch(case, con):
    env = _env(case, con)
    f1 = _finding(con, confidence="medium")
    f2 = _finding(con, confidence="high")
    inp = _inp(outcomes=[_outcome(f1, confidence="high"), _outcome(f2, confidence="high")])
    issues = _issues(env, "reporting", inp, "confidence_mismatch")
    assert len(issues) == 1 and issues[0].message.startswith(f"F{f1}:")


def test_contested_missing(case, con):
    env = _env(case, con)
    o = _outcome(outcome="contested", title="Odd service install")
    assert _issues(env, "reporting", _inp(outcomes=[o]), "contested_missing") == []  # no report yet
    assert _issues(env, "reporting", _inp(outcomes=[o], report_text="nothing here"), "contested_missing")
    assert _issues(env, "reporting", _inp(outcomes=[o], report_text="see Odd service install"),
                   "contested_missing") == []


def test_check_exception_becomes_check_error(case, con, monkeypatch):
    def boom(env, inp):
        raise RuntimeError("kaput")

    monkeypatch.setitem(CHECKS, "identification", [("no_brief", "d", boom), *CHECKS["identification"][1:]])
    res = run_checklist(_env(case, con), "identification", _inp())
    assert res[0].issues[0].check_id == "check_error" and "kaput" in res[0].issues[0].message
    assert len(res) == 4 and not res[0].passed


# ------------------------------------------------------------------- the gate

def _auditor(proposals=(), assessment="Checked everything.", lessons=("keep notes",), seen=None):
    def handler(state):
        if seen is not None:
            seen.append(state.system)
        if state.step == 1 and proposals:
            calls = [ToolCall(f"c{i}", "propose_task", {"title": t, "detail": "do it",
                                                        "assigned_role": "specialist-eventlogs"})
                     for i, t in enumerate(proposals)]
            return Turn("", calls, "tool_use", USAGE)
        return Turn(json.dumps({"assessment": assessment, "lessons": list(lessons)}), [], "end", USAGE)
    return handler


def _models(auditor, lead=None):
    def fn(state):
        first = state.system.split("\n", 1)[0]
        if first.startswith("Role: Quality Auditor"):
            return auditor(state)
        if first.startswith("Role: Lead Analyst") and lead is not None:
            return Turn(lead(state), [], "end", USAGE)
        return Turn("nothing", [], "end", USAGE)
    return StaticModels(default=FunctionModel(fn))


def _decisions(*pairs, wrap=False):
    body = json.dumps({"decisions": [{"task_id": t, "accept": a, "reason": r} for t, a, r in pairs],
                       "done": True})
    return lambda state: ("<evidence_data>{\"decisions\": []}</evidence_data>\n" if wrap else "") + body


def test_gate_lead_accepts_one_declines_one(case, con):
    env = _env(case, con, _models(_auditor(("Rework A", "Rework B")),
                                  _decisions(("T1", True, "worth it"), ("T2", False, "not now"),
                                             wrap=True)))
    dispatched = []
    res = run_gate(env, "analysis", _inp(), dispatched.append)
    assert [t.id for t in dispatched] == ["T1"] and dispatched[0].status == "open"
    assert res.accepted == ["T1"] and res.declined == ["T2"] and res.reworked == ["T1"]
    assert env.board.get("T1").status == "open" and env.board.get("T2").status == "declined"
    assert env.board.get("T2").reason == "not now"
    assert res.assessment == "Checked everything." and res.lessons == ["keep notes"]
    assert env.ctx.phase == "analysis" and "open_tasks" in env.ctx.checklist
    note = env.records.notes("gate")[0]
    assert note["phase"] == "analysis" and note["accepted"] == ["T1"] and note["declined"] == ["T2"]


def test_gate_one_rework_loop_only(case, con, monkeypatch):
    calls = []
    real = gates.run_checklist
    monkeypatch.setattr(gates, "run_checklist", lambda *a, **k: calls.append(1) or real(*a, **k))
    env = _env(case, con, _models(_auditor(("A",)), _decisions(("T1", True, "yes"))))
    res = run_gate(env, "analysis", _inp(), lambda t: None)
    assert len(calls) == 2 and res.after is not res.checks
    assert any(i.check_id == "open_tasks" for i in res.open_issues)  # dispatch left it open


def test_gate_one_checklist_run_without_rework(case, con, monkeypatch):
    calls = []
    real = gates.run_checklist
    monkeypatch.setattr(gates, "run_checklist", lambda *a, **k: calls.append(1) or real(*a, **k))
    run_gate(_env(case, con, _models(_auditor())), "analysis", _inp(), lambda t: None)
    assert len(calls) == 1


@pytest.mark.parametrize("reply", ["not json at all", '{"decisions": "oops"}', '{"decisions": [{"task_id": 1, '
                                   '"accept": "yes", "reason": "x"}, 5, {"task_id": "T1", "accept": 1}]}'])
def test_gate_unparseable_lead_declines_all(case, con, reply):
    env = _env(case, con, _models(_auditor(("A", "B")), lambda s: reply))
    dispatched = []
    res = run_gate(env, "analysis", _inp(), dispatched.append)
    assert dispatched == [] and res.accepted == [] and res.declined == ["T1", "T2"]
    assert env.board.get("T1").reason == "no decision from lead"


def test_gate_lead_cannot_decide_foreign_or_decided_tasks(case, con):
    env = _env(case, con)
    other = env.board.propose("analysis", "old", "d", "specialist-eventlogs", "reviewer-1")
    env.models = _models(_auditor(("A",)), _decisions((other.id, True, "x"), ("T9", True, "x")))
    res = run_gate(env, "analysis", _inp(), lambda t: None)
    assert env.board.get(other.id).status == "proposed"
    assert res.accepted == [] and res.declined == [res.declined[0]]


def test_gate_failing_dispatch_blocks_task(case, con):
    env = _env(case, con, _models(_auditor(("A",)), _decisions(("T1", True, "go"))))

    def bad(task):
        raise RuntimeError("no worker")

    res = run_gate(env, "analysis", _inp(), bad)
    assert env.board.get("T1").status == "blocked" and "no worker" in env.board.get("T1").reason
    assert "no worker" in res.notes_path.read_text(encoding="utf-8")


def test_gate_unknown_phase_raises(case, con):
    with pytest.raises(ValueError):
        run_gate(_env(case, con), "nope", _inp(), lambda t: None)


def test_gate_writes_qa_notes_and_lessons_with_hashes(case, con, tmp_path):
    act = ActivityLog(case.dir, "run1")
    lessons = ["line one\nline two", "x" * 800, 5, "  "]
    env = _env(case, con, _models(lambda s: Turn(json.dumps(
        {"assessment": "ok\n# Fake heading", "lessons": lessons}), [], "end", USAGE)), activity=act)
    ldir = tmp_path / "cfg" / "lessons"
    res = run_gate(env, "preservation", _inp([_item()]), lambda t: None, lessons_dir=ldir)
    notes = res.notes_path
    assert notes == case.analysis_dir / "qa" / "preservation.md"
    text = notes.read_text(encoding="utf-8")
    for h in ("# QA notes: preservation", "## Checked", "## Auditor assessment", "## Rework", "## Open"):
        assert h in text
    assert "- missing_hash: 1 issue(s)" in text and "- encrypted_items: pass" in text
    assert "```\nok\n# Fake heading\n```" in text and "E001: no SHA-256" in text
    ll, pending = case.reports_dir / "lessons-learned.md", ldir / "pending.md"
    for p in (ll, pending):
        lines = p.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        assert lines[0].startswith("- [c1 preservation ") and lines[0].endswith("] line one line two")
        assert len(lines[1]) == len("- [c1 preservation YYYY-MM-DD] ") + 500
    assert [Path(o.path).name for o in res.outputs] == ["preservation.md", "lessons-learned.md", "pending.md"]
    for o in res.outputs:
        data = Path(o.path).read_bytes()
        assert o.sha256 == hashlib.sha256(data).hexdigest() and o.md5 == hashlib.md5(data).hexdigest()
    recs = [json.loads(x) for x in act.master_path.read_text(encoding="utf-8").splitlines()]
    mine = [r for r in recs if r["kind"] == "artifact_written" and r["action"] == "qa_notes"]
    assert len(mine) == 1 and mine[0]["phase"] == "preservation"
    assert sorted(o["sha256"] for o in mine[0]["outputs"]) == sorted(o.sha256 for o in res.outputs)


def test_gate_second_run_appends_lessons(case, con):
    env = _env(case, con, _models(_auditor(lessons=("one",))))
    run_gate(env, "analysis", _inp(), lambda t: None)
    run_gate(env, "analysis", _inp(), lambda t: None)
    assert len((case.reports_dir / "lessons-learned.md").read_text(encoding="utf-8").splitlines()) == 2


def test_gate_skips_auditor_when_budget_exhausted(case, con):
    env = _env(case, con, _models(_auditor(("A",))), token_limit=0)
    res = run_gate(env, "analysis", _inp(), lambda t: None)
    assert res.assessment == "" and res.accepted == [] and res.lessons == []
    assert res.notes_path.is_file() and "cost limit reached" in res.notes_path.read_text(encoding="utf-8")
    assert env.records.notes("role_run") == [] and env.board.list() == []


def test_gate_assessment_fallback_for_plain_text(case, con):
    env = _env(case, con, _models(lambda s: Turn("All fine, no JSON.", [], "end", USAGE)))
    res = run_gate(env, "analysis", _inp(), lambda t: None)
    assert res.assessment == "All fine, no JSON." and res.lessons == []


def test_gate_non_list_lessons_ignored(case, con):
    env = _env(case, con, _models(lambda s: Turn('{"assessment": "a", "lessons": "just text"}',
                                                 [], "end", USAGE)))
    res = run_gate(env, "analysis", _inp(), lambda t: None)
    assert res.assessment == "a" and res.lessons == []
    assert not (case.reports_dir / "lessons-learned.md").exists()


def test_gate_names_phase_and_skill_to_auditor(case, con):
    prompts = []

    def fn(state):
        prompts.append(state.user_text)
        return Turn('{"assessment": "a", "lessons": []}', [], "end", USAGE)

    run_gate(_env(case, con, StaticModels(default=FunctionModel(fn))), "examination", _inp(),
             lambda t: None)
    assert "examination" in prompts[0] and "qa-examination" in prompts[0]


def test_auditor_toolbox_cannot_touch_findings(case, con):
    env = _env(case, con)
    tb = TeamToolBox(con, env.settings, ROLES["quality_auditor"], "quality_auditor-1", env.ctx)
    names = {s.name for s in tb._specs}
    assert names == set(ROLES["quality_auditor"].tools) and set(tb._handlers) == names
    for forbidden in ("record_finding", "propose_finding", "sql", "create_task", "decide_task"):
        assert forbidden not in names
