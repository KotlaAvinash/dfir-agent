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
