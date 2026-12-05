import json

import pytest

from dfir.agents.loop import CONTINUE_TEXT, AgentResult, run_agent
from dfir.agents.tools import ToolBox
from dfir.llm.fake import FakeModel
from dfir.llm.types import ModelError, ToolCall, Turn
from dfir.settings import Settings
from dfir.store.loader import load_rows
from dfir.store.schema import open_agent_store, open_store

WRAP = "Step budget reached. Record any remaining findings now, then give your final summary."


def _ev(i):
    return {"kind": "event", "ts_utc": f"2024-03-01T10:{i:02d}:00Z", "artifact": "evtx",
            "host": "WS01", "user": "alice", "message": f"event number {i}",
            "object_path": f"C:\f{i}.txt"}


@pytest.fixture
def con(tmp_path):
    c = open_store(tmp_path / "c.duckdb")
    f = tmp_path / "rows.jsonl"
    f.write_text("\n".join(json.dumps(_ev(i)) for i in range(5)))
    load_rows(c, f, "E001", "test")
    c.close()
    return open_agent_store(tmp_path / "c.duckdb")


@pytest.fixture
def tb(con):
    return ToolBox(con, Settings(workers=1, tools={}), "triage")


def use(*calls, text="", usage=None):
    return Turn(text=text, tool_calls=list(calls), stop="tool_use", usage=usage or {})


def sql(cid="c1"):
    return ToolCall(cid, "sql", {"query": "select count(*) from events"})


def finding(cid="c1"):
    return ToolCall(cid, "record_finding", dict(title="t", severity="high", confidence="medium",
                                                narrative="n", event_ids=[1]))


def test_result_positional():
    r = AgentResult("done", "x", 2)
    assert r.error == ""


def test_tool_then_end(tb, tmp_path):
    fake = FakeModel([use(sql()), Turn("summary")])
    r = run_agent(fake, "s", "t", tb, 10, tmp_path / "t.jsonl")
    assert r.status == "done" and r.final_text == "summary" and r.steps == 2
    assert fake.calls[0]["user_text"] == "t"
    assert fake.calls[1]["tool_results"][0].call_id == "c1"
    assert fake.system == "s"


def test_parallel_tool_calls_one_step(tb, tmp_path):
    fake = FakeModel([use(sql("a"), sql("b"), sql("c")), Turn("ok")])
    r = run_agent(fake, "s", "t", tb, 10, tmp_path / "t.jsonl")
    assert r.steps == 2 and len(fake.calls) == 2
    assert [x.call_id for x in fake.calls[1]["tool_results"]] == ["a", "b", "c"]


def test_model_error_keeps_recorded_findings(tb, con, tmp_path):
    fake = FakeModel([use(finding()), ModelError("boom")])
    r = run_agent(fake, "s", "t", tb, 10, tmp_path / "t.jsonl")
    assert r.status == "model_error" and r.final_text == "" and r.error == "boom"
    assert con.execute("select count(*) from findings").fetchone()[0] == 1


def test_max_steps_gets_wrapup_turn(tb, tmp_path):
    fake = FakeModel([use(sql("a")), use(sql("b")), Turn("wrapped up")])
    r = run_agent(fake, "s", "t", tb, 2, tmp_path / "t.jsonl")
    assert r.status == "max_steps" and r.final_text == "wrapped up" and r.steps == 3
    last = fake.calls[2]
    assert last["user_text"] == WRAP and last["tool_results"][0].call_id == "b"
    assert fake.calls[1]["user_text"] is None


def test_max_steps_bounded_extra_steps(tb, tmp_path):
    fake = FakeModel([use(sql(str(i)), text=f"t{i}") for i in range(20)])
    r = run_agent(fake, "s", "t", tb, 2, tmp_path / "t.jsonl")
    assert r.status == "max_steps" and r.steps == 5 and len(fake.calls) == 5


def test_refusal(tb, tmp_path):
    r = run_agent(FakeModel([Turn("no", stop="refusal")]), "s", "t", tb, 5, tmp_path / "t.jsonl")
    assert r.status == "refused" and r.steps == 1 and r.final_text == "no" and "refus" in r.error


def test_max_tokens_continue_once(tb, tmp_path):
    fake = FakeModel([Turn("part1", stop="max_tokens"), Turn("part2")])
    r = run_agent(fake, "s", "t", tb, 5, tmp_path / "t.jsonl")
    assert r.status == "done" and r.final_text == "part2" and r.steps == 2
    assert fake.calls[1]["user_text"] == CONTINUE_TEXT


def test_max_tokens_twice_returns_partial(tb, tmp_path):
    fake = FakeModel([Turn("a", stop="max_tokens"), Turn("b", stop="max_tokens"), Turn("never")])
    r = run_agent(fake, "s", "t", tb, 5, tmp_path / "t.jsonl")
    assert r.status == "done" and r.final_text == "b" and r.steps == 2


def test_transcript_written(tb, tmp_path):
    p = tmp_path / "sub" / "t.jsonl"
    fake = FakeModel([use(sql(), text="looking", usage={"in": 1}), Turn("fin ü")])
    run_agent(fake, "s", "t", tb, 10, p)
    lines = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()][1:]
    assert [(x["step"], x["direction"]) for x in lines] == [(1, "assistant"), (1, "tool"), (2, "assistant")]
    assert lines[0]["text"] == "looking" and lines[0]["usage"] == {"in": 1}
    assert lines[0]["tool_calls"][0] == {"id": "c1", "name": "sql",
                                         "arguments": {"query": "select count(*) from events"}}
    assert lines[0]["model"] == "fake"
    assert lines[1]["tool_results"][0]["call_id"] == "c1" and not lines[1]["tool_results"][0]["is_error"]
    assert lines[2]["text"] == "fin ü"
    assert b"\r\n" not in p.read_bytes()


def test_transcript_survives_model_error(tb, tmp_path):
    p = tmp_path / "t.jsonl"
    run_agent(FakeModel([use(sql()), ModelError("x")]), "s", "t", tb, 10, p)
    assert len(p.read_text(encoding="utf-8").splitlines()) == 3


def test_tool_exception_becomes_error_result(tb, tmp_path):
    def bad(call):
        raise RuntimeError("kaput")
    tb.call = bad
    fake = FakeModel([use(sql()), Turn("ok")])
    r = run_agent(fake, "s", "t", tb, 10, tmp_path / "t.jsonl")
    assert r.status == "done"
    res = fake.calls[1]["tool_results"][0]
    assert res.is_error and "kaput" in res.content
    assert res.content.startswith('<evidence_data untrusted="true"')



def test_max_tokens_tool_calls_not_executed(tb, con, tmp_path):
    fake = FakeModel([Turn("cut", [finding("x")], stop="max_tokens"), Turn("done")])
    r = run_agent(fake, "s", "t", tb, 5, tmp_path / "t.jsonl")
    assert r.status == "done" and r.steps == 2
    c = fake.calls[1]
    assert c["user_text"] == CONTINUE_TEXT and not c["tool_results"]
    assert "briefly" in CONTINUE_TEXT
    assert con.execute("select count(*) from findings").fetchone()[0] == 0


def test_refusal_ends_run(tb, con, tmp_path):
    fake = FakeModel([Turn("no", [finding("x")], stop="refusal"), Turn("never")])
    r = run_agent(fake, "s", "t", tb, 5, tmp_path / "t.jsonl")
    assert r.status == "refused" and len(fake.calls) == 1
    assert con.execute("select count(*) from findings").fetchone()[0] == 0


def test_cache_usage_in_transcript_and_agent_log(tb, tmp_path):
    u = {"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": 30, "cache_creation_input_tokens": 4}
    p = tmp_path / "t.jsonl"
    run_agent(FakeModel([Turn("x", usage=u)]), "s", "t", tb, 5, p)
    rec = json.loads(p.read_text(encoding="utf-8").splitlines()[1])
    assert rec["usage"]["cache_read_input_tokens"] == 30


def test_model_switch_noted_in_transcript(tb, tmp_path):
    class Sw(FakeModel):
        def start(self, system, tools):
            conv = super().start(system, tools)
            conv.drain_notes = lambda: ["switched to other"] if self.calls else []
            return conv
    p = tmp_path / "t.jsonl"
    run_agent(Sw([Turn("x")]), "s", "t", tb, 5, p)
    recs = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]
    assert any(r["direction"] == "note" and "switched" in r["text"] for r in recs)


def test_continue_allowance_resets(tb, tmp_path):
    fake = FakeModel([Turn("a", stop="max_tokens"), use(sql()), Turn("b", stop="max_tokens"),
                      Turn("c")])
    r = run_agent(fake, "s", "t", tb, 10, tmp_path / "t.jsonl")
    assert r.status == "done" and r.final_text == "c" and r.steps == 4
    assert fake.calls[3]["user_text"] == CONTINUE_TEXT


def test_run_start_record(tb, tmp_path):
    p = tmp_path / "t.jsonl"
    for _ in range(2):
        run_agent(FakeModel([Turn("x")]), "s", "t", tb, 5, p)
    lines = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]
    starts = [x for x in lines if x["direction"] == "run_start"]
    assert len(starts) == 2 and starts[0]["model"] == "fake" and starts[0]["ts"]
    assert lines[0]["direction"] == "run_start"


# --- Task 4: analysis activity logging ----------------------------------------------------

from dfir.activity import ActivityLog  # noqa: E402


def load_activity(case_dir):
    out = []
    for ln in (case_dir / "logs" / "activity.jsonl").read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out


def test_agent_records_steps_tool_calls_and_logs(con, tmp_path):
    act = ActivityLog(tmp_path, "RUN1")
    tb = ToolBox(con, Settings(workers=1, tools={}), "lead", activity=act)
    fake = FakeModel([use(sql(), text="looking"), Turn("summary")])
    r = run_agent(fake, "s", "t", tb, 10, tmp_path / "lead.jsonl", activity=act, agent_name="lead")
    assert r.status == "done"
    recs = load_activity(tmp_path)
    kinds = [x["kind"] for x in recs]
    assert kinds.count("agent_step") == 2 and kinds.count("agent_tool_call") == 1
    started = [x for x in recs if x["kind"] == "agent_started"]
    assert len(started) == 2 and started[0]["status"] == "started" and started[-1]["status"] == "done"
    assert started[0]["details"] == {"model": "fake", "max_steps": 10}
    assert started[-1]["details"]["steps"] == 2 and started[-1]["details"]["final_text"] == "summary"
    fmts = {o["format"] for o in started[-1]["outputs"]}
    assert fmts == {"jsonl", "text"} and all(o["sha256"] for o in started[-1]["outputs"])
    call = [x for x in recs if x["kind"] == "agent_tool_call"][0]
    assert call["action"] == "sql" and call["status"] == "done" and call["actor"] == "agent:lead"
    assert call["details"]["arguments"]["query"] and call["details"]["result_chars"] > 0
    step = [x for x in recs if x["kind"] == "agent_step"][0]
    assert step["details"]["step"] == 1 and step["details"]["stop"] == "tool_use"
    assert step["details"]["text"] == "looking" and step["message"] == "looking"
    alog = tmp_path / "logs/4-analysis/agents" / "lead-RUN1.log"
    assert '"query"' in alog.read_text(encoding="utf-8")


def test_agent_log_cannot_be_forged(con, tmp_path):
    act = ActivityLog(tmp_path, "RUN1")
    tb = ToolBox(con, Settings(workers=1, tools={}), "lead", activity=act)
    fake = FakeModel([use(sql(), text="hi\n[2024-01-01] FORGED step 99"), Turn("a\nstep 7 FAKE")])
    run_agent(fake, "s", "t", tb, 10, tmp_path / "lead.jsonl", activity=act, agent_name="lead")
    text = (tmp_path / "logs/4-analysis/agents" / "lead-RUN1.log").read_text(encoding="utf-8")
    assert "\n[2024-01-01] FORGED" not in text and "\nstep 7 FAKE" not in text
    assert "    [2024-01-01] FORGED" in text


def test_model_error_agent_finished_failed(tb, tmp_path):
    act = ActivityLog(tmp_path, "RUN1")
    r = run_agent(FakeModel([ModelError("boom")]), "s", "t", tb, 10, tmp_path / "t.jsonl",
                  activity=act, agent_name="lead")
    assert r.status == "model_error"
    started = [x for x in load_activity(tmp_path) if x["kind"] == "agent_started"]
    assert len(started) == 2 and started[-1]["status"] == "failed" and started[-1]["error"] == "boom"


def test_max_steps_finishes_partial(tb, tmp_path):
    act = ActivityLog(tmp_path, "RUN1")
    fake = FakeModel([use(sql("a")), use(sql("b")), Turn("wrapped up")])
    run_agent(fake, "s", "t", tb, 2, tmp_path / "t.jsonl", activity=act)
    started = [x for x in load_activity(tmp_path) if x["kind"] == "agent_started"]
    assert started[-1]["status"] == "partial" and started[0]["actor"] == "agent:agent"


def test_failed_tool_call_logged_failed(tb, tmp_path):
    act = ActivityLog(tmp_path, "RUN1")
    bad = ToolCall("x", "sql", {"query": "drop table events"})
    run_agent(FakeModel([use(bad), Turn("ok")]), "s", "t", tb, 10, tmp_path / "t.jsonl", activity=act)
    call = [x for x in load_activity(tmp_path) if x["kind"] == "agent_tool_call"][0]
    assert call["status"] == "failed"


def test_record_finding_logs_finding_recorded(con, tmp_path):
    act = ActivityLog(tmp_path, "RUN1")
    tb = ToolBox(con, Settings(workers=1, tools={}), "lead", round=3, activity=act)
    res = tb.call(ToolCall("c", "record_finding", dict(title="T", severity="high", confidence="low",
                                                       narrative="n", event_ids=[1, 2], mitre=["T1059"])))
    assert not res.is_error
    bad = tb.call(ToolCall("c", "record_finding", dict(title="T", severity="high", confidence="low",
                                                       narrative="n", event_ids=[])))
    assert bad.is_error
    recs = [x for x in load_activity(tmp_path) if x["kind"] == "finding_recorded"]
    assert len(recs) == 1 and recs[0]["actor"] == "agent:lead" and recs[0]["action"] == "record_finding"
    d = recs[0]["details"]
    assert d["event_ids"] == [1, 2] and d["round"] == 3 and d["mitre"] == ["T1059"]
    assert d["title"] == "T" and d["severity"] == "high" and d["confidence"] == "low" and d["finding_id"]


def test_no_activity_keeps_old_behaviour(tb, tmp_path):
    r = run_agent(FakeModel([use(finding()), Turn("x")]), "s", "t", tb, 10, tmp_path / "t.jsonl")
    assert r.status == "done"
    assert not (tmp_path / "logs" / "activity.jsonl").exists() and not (tmp_path / "logs").exists()
