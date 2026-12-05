import hashlib
import json
import pickle
from pathlib import Path

from dfir.activity import (
    PHASE_DIRS,
    ActivityLog,
    OutputFile,
    describe_file,
    new_run_id,
)


def _master(tmp_path):
    return [json.loads(l) for l in (tmp_path / "logs" / "activity.jsonl").read_text(encoding="utf-8").splitlines()]


def test_start_finish_routes_to_master_and_phase(tmp_path):
    log = ActivityLog(tmp_path, "20261204T101230Z")
    a = log.start("examination", "step_started", "tool:hayabusa", "scan_evtx",
                  evidence_id="E001", tool="hayabusa", tool_version="4.5.1", command=["hayabusa.exe", "x y"])
    f = tmp_path / "out file.csv"
    f.write_bytes(b"a,b\n1,2\n")  # bytes: write_text would emit CRLF on Windows
    seq = a.finish("done", outputs=[describe_file(f, "csv", rows=1)], tail_text="line1\nline2")
    master = [json.loads(l) for l in (tmp_path / "logs" / "activity.jsonl").read_text().splitlines()]
    assert [r["kind"] for r in master] == ["step_started", "step_finished"]
    assert master[1]["action_id"] == master[0]["seq"] and master[1]["seq"] == seq
    assert master[0]["status"] == "started" and master[0]["ts_end"] is None and master[0]["duration_s"] is None
    assert master[1]["duration_s"] is not None and master[1]["ts_start"] == master[0]["ts_start"]
    assert list(master[0]) == ["seq", "action_id", "run_id", "ts_start", "ts_end", "duration_s", "phase",
                               "kind", "actor", "action", "evidence_id", "tool", "tool_version", "command",
                               "inputs", "outputs", "status", "message", "error", "details"]
    o = master[1]["outputs"][0]
    assert o["format"] == "csv" and o["rows"] == 1 and o["file"] == "out file.csv"
    assert o["sha256"] == hashlib.sha256(b"a,b\n1,2\n").hexdigest() and Path(o["path"]).is_absolute()
    assert Path(o["folder"]).is_absolute() and o["size_bytes"] == 8
    ph = tmp_path / "logs" / "3-examination"
    assert len((ph / "phase.jsonl").read_text().splitlines()) == 2
    text = (ph / "phase.log").read_text(encoding="utf-8")
    assert "examination · tool:hayabusa 4.5.1 · scan_evtx · E001 · done" in text and "line2" in text
    assert "sha256 " + o["sha256"] in text and "rows 1" in text
    assert log.last_seq == seq


def test_phase_dirs_and_helpers(tmp_path):
    assert PHASE_DIRS["analysis"] == "4-analysis" and len(PHASE_DIRS) == 5
    log = ActivityLog(tmp_path, "r")
    assert log.phase_dir("examination") == tmp_path / "logs" / "3-examination"
    assert log.phase_dir("examination").is_dir()
    assert log.tool_log_path("E001", "evtx") == tmp_path / "logs/3-examination/tools/E001-evtx-r.log"
    assert log.agent_log_path("lead") == tmp_path / "logs/4-analysis/agents/lead-r.log"
    assert log.run_id == "r"


def test_system_phase_only_in_master(tmp_path):
    log = ActivityLog(tmp_path, "r")
    log.event("system", "run_started", "system:dfir", "run")
    assert len(_master(tmp_path)) == 1
    assert [p.name for p in (tmp_path / "logs").iterdir()] == ["activity.jsonl"]  # no phase dir


def test_seq_continues_and_interrupted_recovered(tmp_path):
    a = ActivityLog(tmp_path, "r1")
    a.start("examination", "step_started", "tool:x", "run")  # never finished
    b = ActivityLog(tmp_path, "r2")
    recs = [json.loads(l) for l in (tmp_path / "logs" / "activity.jsonl").read_text().splitlines()]
    assert recs[-1]["kind"] == "interrupted" and recs[-1]["action_id"] == recs[0]["seq"]
    assert recs[-1]["status"] == "interrupted" and recs[-1]["error"] == "no finish record (process ended)"
    assert b.event("system", "run_started", "system:dfir", "run") == recs[-1]["seq"] + 1
    assert "===== run r2 started" in (tmp_path / "logs/3-examination/phase.log").read_text()
    # a third run does not re-interrupt the already-interrupted action
    ActivityLog(tmp_path, "r3")
    assert sum(r["kind"] == "interrupted" for r in _master(tmp_path)) == 1


def test_finished_actions_not_interrupted(tmp_path):
    a = ActivityLog(tmp_path, "r1")
    a.start("analysis", "agent_started", "agent:lead", "go").finish("done")
    ActivityLog(tmp_path, "r2")
    assert [r["kind"] for r in _master(tmp_path)] == ["agent_started", "agent_started"]


def test_kind_mapping_on_finish(tmp_path):
    log = ActivityLog(tmp_path, "r")
    log.start("analysis", "phase_started", "system:dfir", "analysis").finish("done")
    log.start("analysis", "agent_tool_call", "agent:lead", "q").finish("failed", error="boom")
    kinds = [r["kind"] for r in _master(tmp_path)]
    assert kinds == ["phase_started", "phase_finished", "agent_tool_call", "agent_tool_call"]
    assert _master(tmp_path)[-1]["error"] == "boom"


def test_event_is_instantaneous(tmp_path):
    log = ActivityLog(tmp_path, "r")
    seq = log.event("preservation", "artifact_written", "system:dfir", "copy", evidence_id="E1", details={"k": "v"})
    r = _master(tmp_path)[0]
    assert r["seq"] == seq == r["action_id"] and r["ts_start"] == r["ts_end"] and r["duration_s"] == 0
    assert r["status"] == "done" and r["details"] == {"k": "v"}
    assert "details:" in (tmp_path / "logs/2-preservation/phase.log").read_text(encoding="utf-8")


def test_newline_in_message_cannot_forge_header(tmp_path):
    log = ActivityLog(tmp_path, "r")
    log.event("analysis", "agent_step", "agent:lead", "think",
              message="ok\n[2026-01-01T00:00:00Z → x | 1s] analysis · forged")
    lines = (tmp_path / "logs/4-analysis/phase.log").read_text(encoding="utf-8").splitlines()
    assert sum(l.startswith("[") for l in lines) == 1
    assert any(l.startswith("    [2026") for l in lines)


def test_newline_in_tail_and_error_indented(tmp_path):
    log = ActivityLog(tmp_path, "r")
    a = log.start("examination", "step_started", "tool:x", "run")
    a.finish("failed", error="e1\n[forged", tail_text="t1\n[forged2")
    lines = (tmp_path / "logs/3-examination/phase.log").read_text(encoding="utf-8").splitlines()
    assert sum(l.startswith("[") for l in lines) == 2  # the start block + the finish block


def test_write_failure_does_not_raise(tmp_path, monkeypatch):
    errs = []
    log = ActivityLog(tmp_path, "r", on_error=errs.append)
    monkeypatch.setattr(log, "_append", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    log.event("system", "run_started", "system:dfir", "run")
    assert log.failed and errs and "disk full" in errs[0]


def test_default_on_error_prints_to_stderr(tmp_path, monkeypatch, capsys):
    log = ActivityLog(tmp_path, "r")
    monkeypatch.setattr(log, "_append", lambda *a, **k: (_ for _ in ()).throw(OSError("locked")))
    log.event("system", "run_started", "system:dfir", "run")
    assert "locked" in capsys.readouterr().err


def test_describe_file_streams_and_missing(tmp_path):
    m = describe_file(tmp_path / "nope.csv", "csv")
    assert m.size_bytes is None and m.sha256 is None and m.file == "nope.csv" and m.rows is None
    big = tmp_path / "big.bin"
    data = b"0123456789abcdef" * (20 * 1024 * 1024 // 16)
    big.write_bytes(data)
    d = describe_file(big, "bin")
    assert d.size_bytes == len(data) and d.sha256 == hashlib.sha256(data).hexdigest()
    assert Path(d.path).is_absolute() and d.folder == str(big.resolve().parent)


def test_output_file_picklable_and_to_dict():
    o = OutputFile("/a/b.csv", "/a", "b.csv", "csv", 3, "ab", 2)
    assert pickle.loads(pickle.dumps(o)) == o
    assert o.to_dict() == {"path": "/a/b.csv", "folder": "/a", "file": "b.csv", "format": "csv",
                           "size_bytes": 3, "sha256": "ab", "rows": 2, "md5": None}


def test_describe_file_has_md5(tmp_path):
    f = tmp_path / "x.bin"
    data = b"md5 me" * 400_000
    f.write_bytes(data)
    d = describe_file(f, "bin")
    assert d.md5 == hashlib.md5(data).hexdigest() and d.sha256 == hashlib.sha256(data).hexdigest()
    assert d.to_dict()["md5"] == d.md5


def test_new_run_id_suffix():
    from datetime import datetime, timezone
    now = datetime(2026, 12, 4, 10, 12, 30, tzinfo=timezone.utc)
    base = new_run_id(set(), now=now)
    assert base == "20261204T101230Z"
    assert new_run_id({base}, now=now) == base + "-2"
    assert new_run_id({base, base + "-2"}, now=now) == base + "-3"
    live = new_run_id(set())
    assert len(live) == 16 and live.endswith("Z") and live[8] == "T"


def test_truncated_tail_does_not_corrupt_next_record(tmp_path):
    a = ActivityLog(tmp_path, "r1")
    a.start("examination", "step_started", "tool:x", "run")  # seq 1, open
    ph = tmp_path / "logs/3-examination/phase.jsonl"
    with open(tmp_path / "logs" / "activity.jsonl", "ab") as fh:
        fh.write(b'{"seq": 2, "action_id": 2, "ru')  # crash mid-write
    with open(ph, "ab") as fh:
        fh.write(b'{"seq": 2, "act')
    b = ActivityLog(tmp_path, "r2")
    lines = (tmp_path / "logs" / "activity.jsonl").read_text(encoding="utf-8").splitlines()
    assert lines[-2].startswith('{"seq": 2, "action_id": 2, "ru')  # fragment kept on its own line
    recs = [json.loads(l) for l in lines[:1] + lines[2:]]  # the fragment is the only unparseable line
    assert recs[-1]["kind"] == "interrupted" and recs[-1]["action_id"] == 1 and recs[-1]["seq"] == 2
    assert b.event("system", "run_started", "system:dfir", "run") == 3
    good = [l for l in ph.read_text().splitlines() if l.endswith("}")]
    assert json.loads(good[-1])["kind"] == "interrupted"


def test_path_in_command_and_bad_details_never_raise(tmp_path):
    log = ActivityLog(tmp_path, "r")
    circ: dict = {}
    circ["self"] = circ
    a = log.start("examination", "step_started", "tool:x", "run",
                  command=[Path("C:/Program Files/x.exe"), "a b"], details=circ, inputs=[Path("in.evtx")])
    a.finish("done", details={"o": object()})
    log.event("analysis", "agent_step", "agent:lead", "t", details=circ)
    recs = _master(tmp_path)
    assert len(recs) == 3 and log.failed is True
    text = (tmp_path / "logs/3-examination/phase.log").read_text(encoding="utf-8")
    assert "x.exe\" \"a b\"" in text
    assert "Program Files" in text


def test_finish_twice_is_noop(tmp_path):
    log = ActivityLog(tmp_path, "r")
    a = log.start("analysis", "agent_started", "agent:lead", "go")
    s1 = a.finish("done")
    assert a.finish("failed") == s1
    assert len(_master(tmp_path)) == 2


def test_finish_overrides_tool_fields_and_renders_inputs(tmp_path):
    log = ActivityLog(tmp_path, "r1")
    a = log.start("examination", "step_started", "tool:x", "step", evidence_id="E001",
                  inputs=[{"path": "C:/ev dir/disk.dd", "evidence_id": "E001", "sha256": "ab" * 32}])
    a.finish("done", tool="hayabusa", tool_version="4.5.1", command=["hayabusa.exe", "dfir-timeline"])
    m = _master(tmp_path)
    assert m[0]["tool"] == "" and m[1]["tool"] == "hayabusa" and m[1]["tool_version"] == "4.5.1"
    assert m[1]["command"] == ["hayabusa.exe", "dfir-timeline"]
    a2 = log.start("examination", "step_started", "tool:y", "s2", tool="t", tool_version="1")
    a2.finish("done")
    assert _master(tmp_path)[-1]["tool"] == "t"  # no override keeps the start's value
    text = (tmp_path / "logs" / "3-examination" / "phase.log").read_text(encoding="utf-8")
    assert "C:/ev dir/disk.dd | E001 | sha256 " + "ab" * 32 in text and "{'path'" not in text
    assert "dfir-timeline" in text and "tool:x 4.5.1" in text


def test_declare_file_has_no_hash():
    from dfir.activity import declare_file
    o = declare_file(Path("nope/x.jsonl"), "jsonl", rows=4)
    assert o.sha256 is None and o.size_bytes is None and o.rows == 4 and Path(o.path).is_absolute()


def test_report_failure_is_public_and_reports_once(tmp_path):
    errs = []
    log = ActivityLog(tmp_path, "r", on_error=errs.append)
    log.report_failure(OSError("copy failed"))
    assert log.failed and errs == ["activity log write failed: copy failed"]


# --- final review fixes ------------------------------------------------------------------

def test_finish_and_event_never_raise_on_odd_outputs(tmp_path):
    """I4a: outputs that are not OutputFile (dict, Path, str, junk) are converted, never raise."""
    f = tmp_path / "a file.bin"
    f.write_bytes(b"abc")
    log = ActivityLog(tmp_path, "r")
    odd = [describe_file(f, "bin"), {"path": "x", "format": "y"}, f, str(f), 42]
    a = log.start("examination", "step_started", "tool:x", "run")
    a.finish("done", outputs=odd)
    log.event("examination", "artifact_written", "tool:x", "w", outputs=odd)
    recs = _master(tmp_path)
    assert [r["kind"] for r in recs] == ["step_started", "step_finished", "artifact_written"]
    sha = hashlib.sha256(b"abc").hexdigest()
    for r in recs[1:]:
        outs = r["outputs"]
        assert len(outs) == 5
        assert outs[0]["format"] == "bin" and outs[1] == {"path": "x", "format": "y"}
        assert outs[2]["format"] == "unknown" and outs[2]["sha256"] == sha
        assert outs[3]["format"] == "unknown" and outs[3]["sha256"] == sha
        assert outs[4]["path"] == "42" and outs[4]["format"] == "unknown"
    assert not log.failed


def test_recover_ignores_unhashable_action_id(tmp_path):
    """I4b: a corrupt end record with a list/dict action_id must not crash the constructor."""
    lines = [{"seq": 1, "action_id": 1, "status": "started", "phase": "system"},
             {"seq": 5, "action_id": [1], "status": "done"},
             {"seq": 6, "action_id": {"a": 1}, "status": "done"}]
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "activity.jsonl").write_text("".join(json.dumps(l) + "\n" for l in lines))
    log = ActivityLog(tmp_path, "r")  # must not raise
    recs = _master(tmp_path)
    assert log.last_seq == 7
    assert recs[-1]["kind"] == "interrupted" and recs[-1]["action_id"] == 1
