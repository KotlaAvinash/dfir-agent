import json

import pytest

from dfir.case import Case
from dfir.llm.fake import FakeModel
from dfir.llm.types import ModelError, ToolCall, Turn
from dfir.settings import Settings
from dfir.store.loader import load_rows
from dfir.store.schema import open_agent_store, open_store
from dfir.team.board import TaskBoard
from dfir.team.budget import Budget
from dfir.team.config import TeamSettings
from dfir.team.env import TeamEnv
from dfir.team.models import StaticModels
from dfir.team.records import TeamRecords
from dfir.team.roles import ROLES, specialist
from dfir.team.skills import SkillLibrary
from dfir.team.toolbox import TeamContext


@pytest.fixture
def case(tmp_path):
    return Case.open(tmp_path, "c1")


@pytest.fixture
def con(case):
    c = open_store(case.db_path)
    f = case.dir / "rows.jsonl"
    f.write_text("\n".join(json.dumps({"kind": "event", "ts_utc": f"2024-03-01T10:0{i}:00Z",
                                       "artifact": "evtx", "host": "WS01", "user": "alice",
                                       "message": f"event {i}"}) for i in range(3)))
    load_rows(c, f, "E001", "test")
    c.execute("UPDATE events SET family = 'eventlogs'")
    c.close()
    con = open_agent_store(case.db_path)
    yield con
    con.close()


def _env(case, con, models, token_limit=5_000_000):
    rec = TeamRecords(case.dir / "team")
    roster = [ROLES["lead"], specialist("eventlogs"), ROLES["reviewer"]]
    ctx = TeamContext(TaskBoard(rec), rec, SkillLibrary.load(), [r.name for r in roster])
    return TeamEnv(con, case, Settings(workers=1, tools={}), TeamSettings(), models, rec,
                   ctx.board, Budget(token_limit, 25.0, {}), ctx, roster)


def test_run_role_metered_and_transcript(case, con):
    usage = {"input_tokens": 100, "output_tokens": 20}
    call = ToolCall("t1", "propose_finding", {
        "title": "Odd event", "severity": "low", "confidence": "low",
        "narrative": "Something happened.", "event_ids": [1]})
    model = FakeModel([Turn("", [call], "tool_use", usage), Turn("done", [], "end", usage)])
    env = _env(case, con, StaticModels(default=model))
    run = env.run_role(env.role("specialist-eventlogs"), "analyse")
    assert run.instance == "specialist-eventlogs-1" and run.result.status == "done"
    assert (case.agents_dir / "team" / "specialist-eventlogs-1.jsonl").is_file()
    assert env.budget.totals()["tokens"] == 240
    fid = con.execute("SELECT id FROM findings").fetchone()[0]
    assert run.toolbox.proposed_findings == [fid]
    assert "Skills you can load" in model.system and "writing-findings" in model.system
    note = env.records.notes("role_run")[0]
    assert note["instance"] == run.instance and note["proposed_findings"] == [fid]


def test_run_role_missing_model_returns_model_error(case, con):
    env = _env(case, con, StaticModels())
    run = env.run_role(env.role("lead"), "go")
    assert run.result.status == "model_error" and "lead" in run.result.error
    assert env.records.notes("role_run")[0]["status"] == "model_error"


def test_run_role_toolbox_failure_returns_model_error(case, con, monkeypatch):
    from dfir.team import env as env_mod

    def boom(*a, **k):
        raise RuntimeError("toolbox broke")
    monkeypatch.setattr(env_mod, "TeamToolBox", boom)
    env = _env(case, con, StaticModels(default=FakeModel([Turn("done", [], "end", {})])))
    run = env.run_role(env.role("lead"), "go")
    assert run.result.status == "model_error" and "toolbox broke" in run.result.error
    assert run.toolbox.proposed_findings == [] and run.toolbox.proposed_tasks == []
    assert run.toolbox.skills_used == []
    note = env.records.notes("role_run")[0]
    assert note["status"] == "model_error" and note["transcript"] is None


def test_run_role_note_transcript_relative_to_case(case, con):
    env = _env(case, con, StaticModels(default=FakeModel([Turn("done", [], "end", {})])))
    env.run_role(env.role("lead"), "go")
    note = env.records.notes("role_run")[0]
    assert note["transcript"] == "06_analysis/agents/team/lead-1.jsonl"
    assert (case.dir / note["transcript"]).is_file()


def test_ask_returns_text_and_handles_model_error(case, con):
    ok = FakeModel([Turn("answer", [], "end", {"input_tokens": 5, "output_tokens": 1})])
    env = _env(case, con, StaticModels(default=ok))
    inst, text = env.ask(env.role("reviewer"), "question?", system="sys")
    assert (inst, text) == ("reviewer-1", "answer")
    assert ok.system == "sys\n\nIn this message you have no tools: answer in text only."
    assert ok.tools == [] and env.budget.totals()["tokens"] == 6
    lines = [json.loads(x) for x in (case.agents_dir / "team" / "reviewer-1.jsonl").read_text().splitlines()]
    assert [x["direction"] for x in lines] == ["user", "assistant"]
    assert lines[1]["model"] and lines[1]["usage"] == {"input_tokens": 5, "output_tokens": 1}
    bad = _env(case, con, StaticModels(default=FakeModel([ModelError("down")])))
    assert bad.ask(bad.role("reviewer"), "q") == ("reviewer-1", "")
    assert bad.records.notes("ask_failed")
    refuse = _env(case, con, StaticModels(default=FakeModel([Turn("no", [], "refusal")])))
    assert refuse.ask(refuse.role("reviewer"), "q")[1] == ""
    assert _env(case, con, StaticModels()).ask(ROLES["reviewer"], "q")[1] == ""


def test_budget_ok_notes_once(case, con):
    env = _env(case, con, StaticModels(), token_limit=10)
    assert env.budget_ok()
    env.budget.add("x-1", "m", {"input_tokens": 50})
    assert not env.budget_ok() and not env.budget_ok()
    assert env.notes == ["cost limit reached: no new work started"]


def test_declare_transcripts_describes_and_declares(case, con):
    from dfir.activity import ActivityLog
    ok = FakeModel([Turn("answer", [], "end", {}), Turn("done", [], "end", {})])
    env = _env(case, con, StaticModels(default=ok))
    act = ActivityLog(case.dir, "r1")
    env.activity = act
    env.ask(env.role("reviewer"), "q")
    env.run_role(env.role("lead"), "go")
    missing = _env(case, con, StaticModels())
    missing.roster.append(ROLES["report_writer"])
    missing.run_role(missing.role("report_writer"), "go")  # model_error: writes no transcript
    assert not [n for n in missing.records.notes("role_run") if n["transcript"]]
    outs = env.declare_transcripts()
    assert sorted(o.file for o in outs) == ["lead-1.jsonl", "reviewer-1.jsonl"]
    assert all(o.sha256 and o.md5 and o.format == "jsonl" for o in outs)
    assert missing.declare_transcripts() == [] and not missing.records.notes("role_run")[0]["transcript"]
