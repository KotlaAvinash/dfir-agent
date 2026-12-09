"""Task 6: process-tree kill on stop/timeout, and antivirus-quarantine detection."""
import subprocess
import sys
import time

import psutil
import pytest

import fake_parsers  # noqa: F401  (registers test parsers)
from dfir.activity import ActivityLog
from dfir.pipeline import runner
from dfir.pipeline.runner import QUARANTINE_NOTE, StepRecord, recheck_outputs, run_pipeline
from test_runner import _write_pb, env, load_activity  # noqa: F401  (env is a fixture)


def _wait_gone(pid: int, secs: float = 5.0) -> bool:
    try:
        psutil.Process(pid).wait(secs)
        return not psutil.pid_exists(pid) or psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return True
    except psutil.TimeoutExpired:
        return False


def test_timeout_kills_tool_grandchild(env):
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 3
    _write_pb(pbdir, "t", [("gc", "grandchild_parser", [])])
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["gc"].status == "failed" and recs["gc"].notes == ["timeout after 3s"]
    pid = int((case.work_dir / "E001" / "gc" / "gc.pid").read_text(encoding="utf-8"))
    assert _wait_gone(pid), "the tool grandchild survived the step timeout"


def test_stop_kills_whole_tree_directly(tmp_path):
    code = ("import subprocess, sys, time\n"
            "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "open(sys.argv[1], 'w').write(str(c.pid))\n"
            "time.sleep(60)\n")
    pidfile = tmp_path / "pid"
    proc = subprocess.Popen([sys.executable, "-c", code, str(pidfile)])
    for _ in range(100):
        if pidfile.exists() and pidfile.read_text():
            break
        time.sleep(0.1)
    gc = int(pidfile.read_text())

    class _P:  # the multiprocessing.Process surface _stop uses
        pid = proc.pid

        def terminate(self):
            proc.terminate()

        def kill(self):
            proc.kill()

        def join(self, t=None):
            try:
                proc.wait(t)
            except subprocess.TimeoutExpired:
                pass

        def is_alive(self):
            return proc.poll() is None

    runner._stop(_P())
    assert _wait_gone(gc)
    assert proc.poll() is not None


def test_stop_tolerates_dead_process():
    class _Dead:
        pid = 2 ** 22 + 12345

        def terminate(self):
            pass

        def kill(self):
            pass

        def join(self, t=None):
            pass

        def is_alive(self):
            return False

    runner._stop(_Dead())  # no raise


def test_removed_output_makes_step_partial_with_limitation(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("q", "quarantined_parser", []), ("ok", "ok_parser", [])])
    act = ActivityLog(case.dir, "r1")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con, activity=act)}
    msg = QUARANTINE_NOTE.format(file="tool.csv")
    assert msg == ("tool.csv was removed or blocked after it was written — antivirus quarantine likely; "
                   "add Defender exclusions for the case folder and tools (see README)")
    assert recs["q"].status == "partial" and msg in recs["q"].notes
    assert recs["ok"].status == "done"
    ev = [r for r in load_activity(case.dir) if r["kind"] == "output_removed"]
    assert len(ev) == 1 and ev[0]["message"] == msg
    assert case.load_state("steps")["E001"]["q"]["status"] == "partial"


def test_recheck_at_end_of_run_reports_late_removal(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("l", "logging_parser", [])])
    act = ActivityLog(case.dir, "r1")
    recs = run_pipeline(case, manifest, settings, con, activity=act)
    assert recs[0].status == "done" and recs[0].watch
    assert recheck_outputs(recs, act) == []
    (case.work_dir / "E001" / "l" / "tool.log").unlink()  # defender takes it a little later
    lims = recheck_outputs(recs, act)
    assert lims == [QUARANTINE_NOTE.format(file="tool.log")]
    assert any(r["kind"] == "output_removed" for r in load_activity(case.dir))


def test_recheck_detects_size_change_and_never_raises(tmp_path):
    f = tmp_path / "x.csv"
    f.write_text("abc", encoding="utf-8")
    rec = StepRecord("E1", "s", "done", watch=[(str(f), "x.csv", 3)])
    assert recheck_outputs([rec]) == []
    f.write_text("abcd", encoding="utf-8")
    assert recheck_outputs([rec]) == [QUARANTINE_NOTE.format(file="x.csv")]
    assert recheck_outputs(None) == []


def test_resumed_pending_load_has_no_false_output_removed(env):
    from dfir.pipeline.base import StepOutput
    from dfir.activity import describe_file

    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("l", "logging_parser", [])])
    run_pipeline(case, manifest, settings, con)
    work = case.work_dir / "E001" / "l"
    out = StepOutput("done", work / "rows.jsonl", {"n": 3}, ["logged"], tool="fake-log",
                     outputs=[describe_file(work / "rows.jsonl", "jsonl", 3),
                              describe_file(work / "tool.log", "text")], log_file=work / "tool.log")
    state = case.load_state("steps")
    state["E001"]["l"]["status"] = "pending_load"
    state["E001"]["l"]["pending"] = runner._pending_payload(out, work / "rows.jsonl", "", None, "done", ["logged"])
    case.save_state("steps", state)
    act = ActivityLog(case.dir, "r2")
    recs = run_pipeline(case, manifest, settings, con, activity=act)
    assert recs[0].status == "done" and recs[0].watch  # resumed, loaded, outputs intact
    assert not [r for r in load_activity(case.dir) if r["kind"] == "output_removed"]
    assert recheck_outputs(recs, act) == []


def _parse_runs(case, step):
    import json
    return sum(1 for ln in case.custody_path.read_text(encoding="utf-8").splitlines()
               if json.loads(ln).get("action") == "parse" and json.loads(ln).get("step") == step)


def test_step_whose_output_was_removed_at_finish_runs_again(env):
    """A quarantine seen when the step finished makes it partial; the next run does not reuse it
    (the user may have added the exclusions since), it runs it again with a note."""
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("q", "quarantined_parser", [])])
    run_pipeline(case, manifest, settings, con)
    entry = case.load_state("steps")["E001"]["q"]
    assert entry["status"] == "partial" and [w[1] for w in entry["watch"]] == ["tool.csv"]
    _write_pb(pbdir, "t", [("q", "logging_parser", [])])  # this time its output survives
    act = ActivityLog(case.dir, "r2")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con, activity=act)}
    assert recs["q"].status == "done" and _parse_runs(case, "q") == 2
    assert any("tool.csv" in n and "run again" in n for n in recs["q"].notes), recs["q"].notes
    assert any(r["kind"] == "step_rerun" and r["action"] == "q" for r in load_activity(case.dir))


def test_step_whose_output_vanished_between_runs_runs_again(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("l", "logging_parser", []), ("k", "ok_parser", [])])
    run_pipeline(case, manifest, settings, con)
    assert run_pipeline(case, manifest, settings, con) and _parse_runs(case, "l") == 1  # intact: reused
    (case.work_dir / "E001" / "l" / "tool.log").unlink()
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["l"].status == "done" and _parse_runs(case, "l") == 2
    assert _parse_runs(case, "k") == 1  # only the step that lost a file
    assert recs["l"].watch  # reused or not, the end-of-run re-check has its files


def test_dependants_of_a_rerun_step_run_again_but_after_only_steps_do_not(env):
    """dissect_evtx_extract lost an output (antivirus): hayabusa needs it and h2 needs hayabusa, so
    both ran on its incomplete output and run again too; m only comes after it (ordering) and is
    reused."""
    case, manifest, settings, con, pbdir, _ = env
    x, h = "dissect_evtx_extract", "hayabusa"
    (pbdir / "t.yaml").write_text(
        "name: t\nsteps:\n"
        f"  - {{id: {x}, parser: logging_parser}}\n"
        f"  - {{id: {h}, parser: ok_parser, needs: [{x}]}}\n"
        f"  - {{id: h2, parser: ok_parser, needs: [{h}]}}\n"
        f"  - {{id: m, parser: ok_parser, after: [{x}]}}\n", encoding="utf-8")
    run_pipeline(case, manifest, settings, con)
    (case.work_dir / "E001" / x / "tool.log").unlink()
    act = ActivityLog(case.dir, "r2")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con, activity=act)}
    assert {s: _parse_runs(case, s) for s in (x, h, "h2", "m")} == {x: 2, h: 2, "h2": 2, "m": 1}
    assert f"run again: input step {x} was re-run" in recs[h].notes
    assert f"run again: input step {h} was re-run" in recs["h2"].notes
    assert recs["m"].status == "done"
    reused = {r["action"] for r in load_activity(case.dir)
              if r.get("run_id") == "r2" and r.get("message") == "reused from earlier run"}
    assert reused == {"m"}  # a step moved back to run is not also shown as reused
    # the note is on this run's record, not kept in the state: a later reuse does not repeat it
    state = case.load_state("steps")["E001"]
    assert not any("run again" in n for s in (x, h, "h2") for n in state[s]["notes"])
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert _parse_runs(case, x) == 2 and not any("run again" in n for n in recs[h].notes)


def test_end_of_run_recheck_marks_the_step_to_run_again(env):
    """A removal found by the end-of-run re-check is not forgotten: the state entry is marked, so
    the next run runs the step again (even if the file came back meanwhile)."""
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("l", "logging_parser", [])])
    act = ActivityLog(case.dir, "r1")
    recs = run_pipeline(case, manifest, settings, con, activity=act)
    log = case.work_dir / "E001" / "l" / "tool.log"
    data = log.read_bytes()
    log.unlink()
    assert recheck_outputs(recs, act, case=case) == [QUARANTINE_NOTE.format(file="tool.log")]
    entry = case.load_state("steps")["E001"]["l"]
    assert entry["status"] == "partial" and entry.get("rerun")
    assert QUARANTINE_NOTE.format(file="tool.log") in entry["notes"]
    log.write_bytes(data)  # restored from quarantine: still re-run, its result was reported partial
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["l"].status == "done" and _parse_runs(case, "l") == 2
    assert "rerun" not in case.load_state("steps")["E001"]["l"]


def test_read_blocked_by_antivirus_is_the_limitation_and_runs_again(env):
    """B1: a parser that could not read its tool's output because antivirus blocked it (listed in
    StepOutput.blocked) gets the antivirus limitation, is partial, and runs again next time."""
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("b", "blocked_read_parser", [])])
    act = ActivityLog(case.dir, "r1")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con, activity=act)}
    msg = QUARANTINE_NOTE.format(file="tool.csv")
    assert recs["b"].status == "partial" and recs["b"].notes == [msg]
    entry = case.load_state("steps")["E001"]["b"]
    assert entry["status"] == "partial" and entry["rerun"] == ["tool.csv"]
    assert any(r["kind"] == "output_removed" and r["action"] == "b" for r in load_activity(case.dir))
    _write_pb(pbdir, "t", [("b", "ok_parser", [])])  # exclusions added: this time it reads fine
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["b"].status == "done" and _parse_runs(case, "b") == 2
    assert any("tool.csv" in n and "run again" in n for n in recs["b"].notes), recs["b"].notes
    assert "rerun" not in case.load_state("steps")["E001"]["b"]


def test_reused_records_carry_their_watch_for_the_recheck(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("l", "logging_parser", [])])
    run_pipeline(case, manifest, settings, con)
    recs = run_pipeline(case, manifest, settings, con)  # reused
    assert _parse_runs(case, "l") == 1 and recs[0].watch
    (case.work_dir / "E001" / "l" / "tool.log").unlink()
    assert recheck_outputs(recs) == [QUARANTINE_NOTE.format(file="tool.log")]


def test_pipeline_owned_index_files_are_not_watched():
    from dfir.activity import OutputFile
    from dfir.pipeline.base import StepOutput

    mk = lambda n: OutputFile(f"/x/{n}", "/x", n, "csv", 5, "a", md5="b")  # noqa: E731
    out = StepOutput("done", outputs=[mk("index_part.csv"), mk("tool.csv")])
    assert [w[1] for w in runner._watched(out)] == ["tool.csv"]


def test_step_context_carries_effective_timeout(env):
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 77
    _write_pb(pbdir, "t", [("c", "ctx_timeout_parser", [])])
    recs = run_pipeline(case, manifest, settings, con)
    assert recs[0].status == "done"
    assert case.load_state("artifacts")["E001"]["c"] == {"timeout_s": 77}
