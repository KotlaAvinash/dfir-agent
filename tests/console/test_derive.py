from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from dfir.console import derive
from dfir.console.caseread import case_rel
from dfir.console.index import ActivityIndex
from .conftest import RUN_ID, VERIFY_NOTE_2, add_agent_run, make_case


def _records(case_dir: Path) -> list[dict]:
    idx = ActivityIndex(case_dir / "logs" / "activity.jsonl")
    idx.refresh()
    return idx.records()


def _run(case_dir: Path) -> list[dict]:
    return derive.run_records(_records(case_dir), RUN_ID)


def test_phases_finished_case(case_root):
    run = _run(make_case(case_root))
    phases = derive.phase_states(run, live=False)
    assert [p["phase"] for p in phases] == ["identification", "preservation", "examination", "analysis",
                                            "reporting"]
    assert all(p["status"] == "done" and p["progress"] == 100 for p in phases)
    by = {p["phase"]: p["info"] for p in phases}
    # examination: hayabusa (done), dissect_windows (failed), evtx_parse (reused) = 3 steps, all finished
    assert by["examination"] == "3/3 steps finished (2 done), 0 running"
    assert by["identification"] == "2 items"
    assert by["preservation"] == "1/2 hashed"  # one definition of items (A4): E002 has no hash yet
    assert by["analysis"] == "1 agents, 2 findings"
    assert by["reporting"] == "1 verified, 1 rejected"
    assert derive.current_phase(phases) == "reporting"
    assert derive.run_status(run, live=False, lock_supported=True) == "done"


def test_phases_open_run(case_root):
    run = _run(make_case(case_root, finished=False))
    exam = lambda live: {p["phase"]: p for p in derive.phase_states(run, live)}["examination"]  # noqa: E731
    assert exam(True)["status"] == "running"
    assert exam(False)["status"] == "interrupted"
    # hayabusa is open; dissect and the reused evtx step are finished: 2 of 3 steps; started 2, finished 1
    assert exam(True)["progress"] == 50
    assert exam(True)["info"] == "2/3 steps finished (1 done), 1 running"
    assert exam(True)["counts"] == {"total": 3, "finished": 2, "done": 1, "running": 1}
    assert derive.run_status(run, live=False, lock_supported=True) == "failed"
    assert derive.run_status(run, live=False, lock_supported=False) == "running"
    assert derive.run_status(run, live=True, lock_supported=True) == "running"
    assert derive.run_status([], live=False, lock_supported=True) == "idle"


def test_run_status_interrupted_is_stopped():
    recs = [{"seq": 1, "kind": "run_started"}, {"seq": 2, "kind": "run_finished", "status": "interrupted"}]
    assert derive.run_status(recs, live=False, lock_supported=True) == "stopped"


def test_not_started_phases_and_times(case_root):
    case = make_case(case_root, finished=False)
    run = _run(case)
    only_ident = [r for r in run if r["phase"] in ("system", "identification")]
    phases = derive.phase_states(only_ident, live=True)
    assert [p["status"] for p in phases] == ["done"] + ["not_started"] * 4
    assert [p["progress"] for p in phases][1:] == [0, 0, 0, 0]
    assert derive.current_phase(phases) == "identification"
    assert derive.run_started_ts(run) == run[0]["ts_start"]
    t0 = datetime.fromisoformat(run[0]["ts_start"].replace("Z", "+00:00"))
    later = datetime.fromtimestamp(t0.timestamp() + 90, tz=timezone.utc)
    assert derive.elapsed_s(run, live=True, now=later) == 90
    assert derive.elapsed_s([], live=False) is None
    assert derive.tools_running(run, live=True) == 1
    assert derive.tools_running(run, live=False) == 0


def test_steps_shape(case_root):
    case = make_case(case_root)
    run = _run(case)
    got = derive.steps(run, case, live=False)
    by = {s["action"]: s for s in got}
    start = next(r for r in run if r["kind"] == "step_started" and r["action"] == "hayabusa")
    hay = by["hayabusa"]
    assert hay["action_id"] == start["seq"]
    assert hay["step_id"] == "E001-hayabusa"
    assert hay["tool"] == "hayabusa" and hay["tool_version"] == "4.5.1"
    assert hay["rows"] == 3 and hay["timeout_s"] == 3600
    assert hay["status"] == "done"
    assert hay["log_path"] == "logs/3-examination/tools/E001-hayabusa-20261204T100000Z.log"
    lines = hay["log_tail"].split("\n")
    assert len(lines) == 50 and lines[-1] == "hayabusa line 70" and lines[0] == "hayabusa line 21"
    assert by["dissect_windows"]["error"] == "dissect failed: unsupported filesystem"
    assert by["dissect_windows"]["status"] == "failed"
    reused = by["evtx_parse"]
    assert reused["status"] == "done"
    evtx_rec = next(r for r in run if r["action"] == "evtx_parse")
    assert reused["action_id"] == evtx_rec["seq"]
    assert reused["tool"] == "evtx" and reused["log_path"] is None and reused["log_tail"] is None
    assert [s["action_id"] for s in got] == sorted(s["action_id"] for s in got)
    assert set(hay) == {"step_id", "action_id", "tool", "tool_version", "action", "evidence_id", "status",
                        "rows", "engine", "elapsed_s", "timeout_s", "command", "outputs", "log_path", "log_tail",
                        "error", "worker_slot", "family", "tool_name", "raw_files", "log", "notes"}
    assert hay["raw_files"] == ["03_parsed/E001/hayabusa.csv"] and hay["log"] == hay["log_path"]


def test_steps_open_run_running_and_interrupted(case_root):
    case = make_case(case_root, finished=False)
    run = _run(case)
    start = next(r for r in run if r["kind"] == "step_started" and r["action"] == "hayabusa")
    t0 = datetime.fromisoformat(start["ts_start"].replace("Z", "+00:00"))
    now = datetime.fromtimestamp(t0.timestamp() + 12, tz=timezone.utc)
    live = {s["action"]: s for s in derive.steps(run, case, live=True, now=now)}
    assert live["hayabusa"]["status"] == "running" and live["hayabusa"]["elapsed_s"] == 12
    assert live["hayabusa"]["log_path"] is None
    dead = {s["action"]: s for s in derive.steps(run, case, live=False)}
    assert dead["hayabusa"]["status"] == "interrupted"


def test_case_rel_behaviour(tmp_path):
    case = tmp_path / "c"
    assert case_rel(case, case / "logs" / "x.log") == "logs/x.log"
    assert case_rel(case, tmp_path / "other" / "x.log") is None
    assert case_rel(case, tmp_path / "cc" / "x.log") is None
    assert case_rel(case, case) is None


def test_agents_and_trail(case_root):
    case = make_case(case_root)
    recs = _records(case)
    ags = derive.agents(recs, case, live_run=None)
    assert len(ags) == 1
    lead = ags[0]
    assert lead["name"] == "lead" and lead["role"] == "Lead investigator"
    assert lead["model"] == "fake-model" and lead["step_budget"] == 60 and lead["steps_used"] == 2
    assert lead["status"] == "done" and lead["run_id"] == RUN_ID
    assert lead["log_path"] == f"logs/4-analysis/agents/lead-{RUN_ID}.log"
    assert lead["current_action"] == "done"
    assert derive.agents_active(ags) == 0

    t = derive.trail(recs, "lead", RUN_ID)
    kinds = [e["kind"] for e in t["entries"]]
    assert kinds == ["thought", "tool_call", "tool_result", "tool_call", "tool_result", "finding", "finding",
                     "thought"]
    assert t["next_after"] is None
    e = t["entries"]
    assert [x["index"] for x in e] == list(range(1, 9))
    assert e[0]["text"] == "Looking for lsass." and e[0]["step"] == 1
    assert e[1]["text"] == 'sql({"query": "select * from events"})' and e[1]["tool"] == "sql"
    assert e[1]["args"] == {"query": "select * from events"}
    assert e[2]["text"] == "3 rows" and e[2]["is_error"] is False
    assert e[4]["text"] == "no column" and e[4]["is_error"] is True
    assert e[5]["text"] == "recorded F1 (high) LSASS credential dump"
    assert e[7]["step"] == 2
    assert set(e[0]) == {"index", "ts", "step", "kind", "text", "tool", "args", "is_error"}

    page = derive.trail(recs, "lead", RUN_ID, limit=3)
    assert [x["index"] for x in page["entries"]] == [1, 2, 3] and page["next_after"] == 3
    rest = derive.trail(recs, "lead", RUN_ID, after=6, limit=3)
    assert [x["index"] for x in rest["entries"]] == [7, 8] and rest["next_after"] is None
    assert derive.trail(recs, "nobody", RUN_ID) is None


def test_agent_status_running_and_stopped(case_root):
    case = make_case(case_root, finished=False)
    recs = _records(case)
    assert derive.agents(recs, case, live_run=RUN_ID)[0]["status"] == "running"
    assert derive.agents_active(derive.agents(recs, case, live_run=RUN_ID)) == 1
    stopped = derive.agents(recs, case, live_run=None)[0]
    assert stopped["status"] == "stopped"
    # the unfinished fixture has no finish record, so the log path falls back to the existing file
    assert stopped["log_path"] == f"logs/4-analysis/agents/lead-{RUN_ID}.log"


def test_agents_one_entry_per_name_and_run(case_root):
    case = make_case(case_root)
    run2 = "20261205T100000Z"
    add_agent_run(case, run2, finished=False)
    recs = _records(case)
    ags = derive.agents(recs, case, live_run=run2)
    assert [(a["name"], a["run_id"], a["status"]) for a in ags] == [("lead", run2, "running"),
                                                                    ("lead", RUN_ID, "done")]
    assert ags[0]["steps_used"] == 1 and ags[1]["steps_used"] == 2
    assert ags[0]["current_action"] == "second look"
    assert ags[1]["log_path"] == f"logs/4-analysis/agents/lead-{RUN_ID}.log"
    assert derive.agents_active(ags) == 1
    # without a live run the open start of the second run is stopped
    assert [a["status"] for a in derive.agents(recs, case, live_run=None)] == ["stopped", "done"]
    assert len(derive.trail(recs, "lead", RUN_ID)["entries"]) == 8
    assert [e["text"] for e in derive.trail(recs, "lead", run2)["entries"]] == ["Second run thought."]


def test_agents_order_newest_run_then_name():
    def start(seq, run, name):
        return {"seq": seq, "action_id": seq, "run_id": run, "kind": "agent_started", "actor": f"agent:{name}",
                "action": "run"}
    recs = [start(1, "R1", "zeta"), start(2, "R1", "alpha"), start(3, "R2", "mid"), start(4, "R2", "lead")]
    got = [(a["run_id"], a["name"]) for a in derive.agents(recs, Path("."), live_run=None)]
    assert got == [("R2", "lead"), ("R2", "mid"), ("R1", "alpha"), ("R1", "zeta")]


def test_activity_findings(case_root):
    recs = _records(make_case(case_root))
    found = {f["id"]: f for f in derive.activity_findings(recs)}
    assert set(found) == {"F1", "F2"}
    assert found["F1"]["status"] == "verified" and found["F1"]["reason"] is None
    assert found["F2"]["status"] == "rejected" and found["F2"]["reason"] == VERIFY_NOTE_2
    assert found["F1"]["title"] == "LSASS credential dump" and found["F1"]["agent"] == "lead"
    assert found["F1"]["mitre"] == ["T1003.001"] and found["F1"]["event_ids"] == [1, 2]
    assert found["F1"]["confidence"] == "high" and found["F1"]["summary"] == ""
    assert set(found["F1"]) == {"id", "title", "severity", "status", "agent", "mitre", "event_ids", "summary",
                                "reason", "recorded_ts", "confidence"}
    ts = derive.recorded_ts_map(recs)
    assert set(ts) == {1, 2} and found["F1"]["recorded_ts"] == ts[1]
