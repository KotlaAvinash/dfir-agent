import hashlib
import json
import re

from dfir.activity import ActivityLog
from dfir.team.records import Discussion, Message, Task, TeamRecords, Vote


def _task(i="T1", status="open", **kw):
    base = dict(id=i, phase="analysis", title="t", detail="d", assigned_role="specialist-eventlogs",
                created_by="lead-1", status=status)
    base.update(kw)
    return Task(**base)


def test_instances_sequential_and_path_safe(tmp_path):
    r = TeamRecords(tmp_path / "team")
    assert r.next_instance("specialist-eventlogs") == "specialist-eventlogs-1"
    assert r.next_instance("specialist-eventlogs") == "specialist-eventlogs-2"
    assert r.next_instance("critic") == "critic-1"
    assert re.fullmatch(r"[a-z0-9_-]+", r.next_instance("specialist-eventlogs"))
    assert r.new_id("T") == "T1" and r.new_id("T") == "T2" and r.new_id("D") == "D1"


def test_task_snapshots_latest_wins(tmp_path):
    r = TeamRecords(tmp_path)
    r.write_task(_task("T1"))
    r.write_task(_task("T2"))
    r.write_task(_task("T1", status="done", result="found"))
    ts = r.tasks()
    assert [t.id for t in ts] == ["T1", "T2"]
    assert ts[0].status == "done" and ts[0].result == "found"
    lines = (tmp_path / "tasks.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3 and "ts" in json.loads(lines[0])


def test_append_only(tmp_path):
    r = TeamRecords(tmp_path)
    r.write_task(_task())
    p = tmp_path / "tasks.jsonl"
    first = p.read_text(encoding="utf-8").splitlines()[0]
    r.write_task(_task(status="working"))
    r.write_task(_task(status="done", result="x"))
    lines = p.read_text(encoding="utf-8").splitlines()
    assert lines[0] == first and len(lines) == 3


def test_discussion_messages_votes_decisions_notes(tmp_path):
    r = TeamRecords(tmp_path)
    d = r.open_discussion("finding", "F1 ünï")
    assert d.id == "D1" and d.status == "open"
    r.add_message(Message(d.id, "critic", "critic-1", "text ü", [1, 2]))
    assert r.messages("D1")[0].ts and r.messages("D2") == []
    r.add_vote(Vote(d.id, "F1", "critic-1", "m", "accept", "why"))
    r.add_vote(Vote("D9", "F2", "critic-2", "m", None, "", error="bad"))
    assert len(r.votes()) == 2 and len(r.votes("D1")) == 1
    r.close_discussion(d, {"result": "accepted"})
    assert d.status == "closed" and d.outcome == {"result": "accepted"}
    r.add_decision("F1", {"verdict": "confirmed"})
    assert r.decisions()[0]["subject"] == "F1"
    r.note("budget", amount=1, p=tmp_path)
    r.note("other")
    assert len(r.notes()) == 2 and r.notes("budget")[0]["amount"] == 1
    assert "ü" in (tmp_path / "messages.jsonl").read_text(encoding="utf-8")


def test_persisted_ts_is_real_for_messages_and_votes(tmp_path):
    r = TeamRecords(tmp_path)
    m = Message("D1", "critic", "critic-1", "hi", [])
    v = Vote("D1", "F1", "critic-1", "m", "accept", "why")
    r.add_message(m)
    r.add_vote(v)
    pm = json.loads((tmp_path / "messages.jsonl").read_text(encoding="utf-8").splitlines()[0])
    pv = json.loads((tmp_path / "votes.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert pm["ts"] and pm["ts"] == m.ts
    assert pv["ts"] and pv["ts"] == v.ts


def test_note_colliding_keys_do_not_overwrite(tmp_path):
    r = TeamRecords(tmp_path)
    r.note("budget", ts="bogus", n=1)  # `kind` itself cannot collide: Python rejects the duplicate kwarg
    n = r.notes("budget")[0]
    assert n["kind"] == "budget" and n["ts"] != "bogus"
    assert n["data_ts"] == "bogus" and n["n"] == 1
    disk = json.loads((tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert disk["kind"] == "budget" and disk["ts"] == n["ts"]


def test_finalize_hashes_files(tmp_path):
    r = TeamRecords(tmp_path)
    r.write_task(_task())
    r.note("x")
    outs = r.finalize()
    assert {o.file for o in outs} >= {"tasks.jsonl", "events.jsonl"}
    for o in outs:
        data = (tmp_path / o.file).read_bytes()
        assert o.md5 == hashlib.md5(data).hexdigest() and o.sha256 == hashlib.sha256(data).hexdigest()


def test_finalize_declares_in_activity(tmp_path):
    log = ActivityLog(tmp_path / "case", "r1")
    r = TeamRecords(tmp_path / "case" / "team", activity=log)
    r.write_task(_task())
    r.finalize()
    recs = [json.loads(l) for l in (tmp_path / "case/logs/activity.jsonl").read_text(encoding="utf-8").splitlines()]
    ev = [x for x in recs if x["kind"] == "artifact_written"]
    assert len(ev) == 1 and ev[0]["actor"] == "system:team" and ev[0]["action"] == "records"
    assert any(o["file"] == "tasks.jsonl" and o["md5"] for o in ev[0]["outputs"])
