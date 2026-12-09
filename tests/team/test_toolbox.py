import json

import pytest

from dfir.case import Case
from dfir.agents.tools import ToolBox, _ArgError
from dfir.llm.types import ToolCall
from dfir.settings import Settings
from dfir.store.loader import load_rows
from dfir.store.schema import open_agent_store, open_store
from dfir.team.board import TaskBoard
from dfir.team.records import TeamRecords
from dfir.team.roles import ROLES, specialist
from dfir.team.skills import SkillLibrary
from dfir.team.toolbox import TeamContext, TeamToolBox

ROSTER = ["lead", "specialist-eventlogs", "reviewer"]


def _ev(i, artifact):
    return {"kind": "event", "ts_utc": f"2024-03-01T10:{i:02d}:00Z", "artifact": artifact,
            "host": "WS01", "user": "alice", "message": f"event {i} on WS01"}


@pytest.fixture
def case(tmp_path):
    return Case.open(tmp_path, "c1")


@pytest.fixture
def con(case):
    c = open_store(case.db_path)
    f = case.dir / "rows.jsonl"
    f.write_text("\n".join(json.dumps(_ev(i, "evtx" if i < 3 else "mft")) for i in range(6)))
    load_rows(c, f, "E001", "test")
    c.execute("UPDATE events SET family = 'eventlogs' WHERE artifact = 'evtx'")
    c.execute("UPDATE events SET family = 'filesystem' WHERE artifact = 'mft'")
    c.close()
    con = open_agent_store(case.db_path)
    yield con
    con.close()


@pytest.fixture
def ctx(case):
    rec = TeamRecords(case.dir / "team")
    return TeamContext(TaskBoard(rec), rec, SkillLibrary.load(), ROSTER, overview="OVERVIEW",
                       register="REGISTER", steps="STEPS", checklist="CHECK")


def _box(con, ctx, role, instance):
    return TeamToolBox(con, Settings(workers=1, tools={}), role, instance, ctx)


def _call(box, tool, **args):
    return box.call(ToolCall("c1", tool, args))


def _names(box):
    return {s.name for s in box.specs()}


def test_role_tools_filtered(con, ctx):
    spec = _names(_box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1"))
    assert "record_finding" not in spec and "propose_finding" in spec and "sql" in spec
    assert "propose_finding" not in _names(_box(con, ctx, ROLES["reviewer"], "reviewer-1"))
    aud = _box(con, ctx, ROLES["quality_auditor"], "quality_auditor-1")
    assert not ({"sql", "propose_finding"} & _names(aud))
    assert "record_finding" not in aud._handlers


def test_specialist_search_family_scoped(con, ctx):
    box = _box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1")
    r = _call(box, "search", text="WS01").content
    assert "(3 rows)" in r
    t = _call(box, "timeline", around="2024-03-01T10:03:00Z", minutes=60).content
    assert "(3 rows)" in t and "mft" not in t
    s = _call(box, "sql", query="SELECT count(*) AS n FROM events").content
    assert "| 6 |" in s
    # unscoped role sees everything
    lead = _box(con, ctx, ROLES["lead"], "lead-1")
    assert "(6 rows)" in _call(lead, "search", text="WS01").content


def test_proposal_without_debate_is_never_verified(con, ctx):
    """A hard-killed run leaves its proposals 'unreviewed': the verifier promotes none of them."""
    from dfir.verify.deterministic import verify_findings
    box = _box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1")
    _call(box, "propose_finding", title="Odd event", severity="low", confidence="low",
          narrative="Something happened.", event_ids=[1])
    assert con.execute("SELECT count(*) FROM findings WHERE status = 'draft'").fetchone()[0] == 0
    assert verify_findings(con).verified == 0
    assert con.execute("SELECT status FROM findings").fetchone()[0] == "unreviewed"


def test_specialist_other_scoped_to_uncategorised(con, ctx):
    con.execute("UPDATE events SET family = NULL WHERE id = 1")
    con.execute("UPDATE events SET family = 'mystery' WHERE id = 4")
    box = _box(con, ctx, specialist("other"), "specialist-other-1")
    r = _call(box, "search", text="WS01").content
    assert "(2 rows)" in r and "event 0 on WS01" in r and "event 3 on WS01" in r
    t = _call(box, "timeline", around="2024-03-01T10:03:00Z", minutes=60).content
    assert "(2 rows)" in t and "event 1 on WS01" not in t
    assert "(0 rows)" in _call(box, "search", text="nothing like this").content


def test_outputs_wrapped_except_skills(con, ctx):
    box = _box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1")
    assert _call(box, "sql", query="SELECT 1 AS x").content.startswith("<evidence_data")
    assert _call(box, "task_board").content.startswith("<evidence_data")
    r = _call(box, "load_skill", name="writing-findings")
    assert not r.is_error and r.content.startswith("Skill writing-findings:\n")
    assert "<evidence_data" not in r.content
    bad = _call(box, "load_skill", name="nope")
    assert bad.is_error and bad.content.startswith("<evidence_data") and "writing-findings" in bad.content
    assert _call(box, "load_skill", name="writing-findings", extra=1).is_error
    assert _call(box, "load_skill").is_error


def test_context_tools(con, ctx):
    box = _box(con, ctx, ROLES["quality_auditor"], "quality_auditor-1")
    assert "CHECK" in _call(box, "gate_checklist").content
    assert "REGISTER" in _call(box, "evidence_register").content
    assert "STEPS" in _call(box, "step_results").content


def test_propose_finding_records_instance_and_skills(con, ctx):
    box = _box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1")
    _call(box, "load_skill", name="writing-findings")
    r = _call(box, "propose_finding", title="Odd event", severity="low", confidence="low",
              narrative="Something happened.", event_ids=[1])
    assert not r.is_error
    row = con.execute("SELECT id, agent, status, verify_note FROM findings").fetchone()
    # fail closed: a proposal is never a draft until a debate supports it
    assert row[1:] == ("specialist-eventlogs-1", "unreviewed", "awaiting team debate")
    assert box.proposed_findings == [row[0]]
    note = ctx.records.notes("finding_proposed")[0]
    assert note["finding_id"] == row[0] and note["skills_used"] == ["writing-findings"]
    assert "findings" not in _names(box)  # specialists have no findings tool
    corr = _box(con, ctx, ROLES["correlation_analyst"], "correlation_analyst-1")
    out = _call(corr, "findings").content
    assert "Odd event" in out and "team_decision" in out


def test_propose_task_unknown_role_is_error(con, ctx):
    box = _box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1")
    r = _call(box, "propose_task", title="t", detail="d", assigned_role="wizard")
    assert r.is_error and "reviewer" in r.content
    ok = _call(box, "propose_task", title="t", detail="d", assigned_role="reviewer")
    assert not ok.is_error and box.proposed_tasks == ["T1"]
    assert ctx.board.get("T1").status == "proposed"


def test_specialist_cannot_create_task(con, ctx):
    box = _box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1")
    assert "create_task" not in _names(box)
    assert _call(box, "create_task", title="t", detail="d", assigned_role="reviewer").is_error
    # even with the handler present, the board refuses a non-Lead
    with pytest.raises(_ArgError, match="only the Lead may create tasks"):
        box._create_task("t", "d", "reviewer")


def test_lead_decide_task(con, ctx):
    spec = _box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1")
    _call(spec, "propose_task", title="a", detail="d", assigned_role="reviewer")
    _call(spec, "propose_task", title="b", detail="d", assigned_role="reviewer")
    lead = _box(con, ctx, ROLES["lead"], "lead-1")
    assert not _call(lead, "decide_task", task_id="T1", accept=True, reason="ok").is_error
    assert ctx.board.get("T1").status == "open"
    assert not _call(lead, "decide_task", task_id="T2", accept=False, reason="dup").is_error
    assert ctx.board.get("T2").status == "declined"
    assert _call(lead, "decide_task", task_id="T9", accept=True, reason="").is_error
    made = _call(lead, "create_task", title="c", detail="d", assigned_role="specialist-eventlogs")
    assert not made.is_error and ctx.board.get("T3").status == "open"


def test_web_lookup_unavailable(con, ctx):
    box = _box(con, ctx, ROLES["researcher"], "researcher-1")
    assert "research is not available" in _call(box, "web_lookup", query="x").content


def test_family_scoped_search_timeline_match_parent(case):
    c = open_store(case.db_path)
    f = case.dir / "p.jsonl"
    msgs = ["100% sure a_b", "100x sure aXb", "plain", "snake_case path", "50%"]
    f.write_text("\n".join(json.dumps({"kind": "event", "ts_utc": f"2024-03-01T10:0{i}:00Z",
                                       "artifact": "evtx", "host": "WS01", "user": "alice",
                                       "message": m}) for i, m in enumerate(msgs)))
    load_rows(c, f, "E001", "test")
    c.execute("UPDATE events SET family = 'eventlogs'")
    c.close()
    con = open_agent_store(case.db_path)
    rec = TeamRecords(case.dir / "team")
    ctx = TeamContext(TaskBoard(rec), rec, SkillLibrary.load(), ROSTER)
    settings = Settings(workers=1, tools={}, sql_row_cap=3)
    plain = ToolBox(con, settings, "x")
    team = TeamToolBox(con, settings, specialist("eventlogs"), "specialist-eventlogs-1", ctx)

    def body(box, tool, **a):
        r = box.call(ToolCall("c", tool, a))
        return r.content.replace(f'tool="{tool}"', "")
    cases = [("search", {"text": "%"}), ("search", {"text": "_"}), ("search", {"text": "a_b"}),
             ("search", {"text": "s", "limit": 1000}), ("search", {"text": "e", "artifact": "evtx"}),
             ("search", {"text": "e", "artifact": "nope"}),
             ("timeline", {"around": "2024-03-01T10:02:00Z", "minutes": 5}),
             ("timeline", {"around": "2024-03-01T10:02:00Z", "minutes": 60, "limit": 1000}),
             ("timeline", {"around": "2024-03-01T10:02:00Z", "host": "WS01"}),
             ("timeline", {"around": "2024-03-01T10:02:00Z", "host": "other"})]
    for tool, args in cases:
        assert body(team, tool, **args) == body(plain, tool, **args), (tool, args)
    assert "(3 rows)" in body(plain, "search", text="s", limit=1000)  # capped at sql_row_cap
    con.close()


def test_findings_tool_shows_team_decision(con, ctx):
    box = _box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1")
    _call(box, "propose_finding", title="Odd event", severity="low", confidence="low",
          narrative="Something happened.", event_ids=[1])
    fid = box.proposed_findings[0]
    ctx.records.add_decision(f"F{fid}", {"outcome": "supported", "votes": 3})
    out = _call(_box(con, ctx, ROLES["lead"], "lead-1"), "findings").content
    assert "supported" in out


def test_load_skill_outside_catalog_is_error(con, ctx):
    box = _box(con, ctx, specialist("eventlogs"), "specialist-eventlogs-1")
    assert ctx.skills.get("reviewing-findings") is not None
    r = _call(box, "load_skill", name="reviewing-findings")
    assert r.is_error and "writing-findings" in r.content and box.skills_used == []


def test_specs_match_role_tools(con, ctx):
    for role in [*ROLES.values(), specialist("eventlogs")]:
        box = _box(con, ctx, role, f"{role.name}-1")
        # no case folder here, so no tool_run (tests/team/test_roles.py::test_tool_run_roles has it)
        want = set(role.tools) - {"tool_run"}
        assert {s.name for s in box.specs()} == want, role.name
        assert set(box._handlers) == want, role.name
