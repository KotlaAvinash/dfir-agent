import json

import pytest

from dfir.agents.loop import AgentResult, run_agent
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
    assert r.status == "refusal" and r.steps == 1 and r.final_text == "no"


def test_max_tokens_continue_once(tb, tmp_path):
    fake = FakeModel([Turn("part1", stop="max_tokens"), Turn("part2")])
    r = run_agent(fake, "s", "t", tb, 5, tmp_path / "t.jsonl")
    assert r.status == "done" and r.final_text == "part2" and r.steps == 2
    assert fake.calls[1]["user_text"] == "Continue."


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


def test_max_tokens_with_tool_calls_answers_them(tb, tmp_path):
    fake = FakeModel([Turn("cut", [sql("x")], stop="max_tokens"), Turn("done")])
    r = run_agent(fake, "s", "t", tb, 5, tmp_path / "t.jsonl")
    assert r.status == "done" and r.steps == 2
    c = fake.calls[1]
    assert c["user_text"] == "Continue." and [x.call_id for x in c["tool_results"]] == ["x"]


def test_continue_allowance_resets(tb, tmp_path):
    fake = FakeModel([Turn("a", stop="max_tokens"), use(sql()), Turn("b", stop="max_tokens"),
                      Turn("c")])
    r = run_agent(fake, "s", "t", tb, 10, tmp_path / "t.jsonl")
    assert r.status == "done" and r.final_text == "c" and r.steps == 4
    assert fake.calls[3]["user_text"] == "Continue."


def test_run_start_record(tb, tmp_path):
    p = tmp_path / "t.jsonl"
    for _ in range(2):
        run_agent(FakeModel([Turn("x")]), "s", "t", tb, 5, p)
    lines = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]
    starts = [x for x in lines if x["direction"] == "run_start"]
    assert len(starts) == 2 and starts[0]["model"] == "fake" and starts[0]["ts"]
    assert lines[0]["direction"] == "run_start"
