"""RunManager + launcher tests, driven by a fake target module (never the real `dfir run`)."""
import json
import os
import time
from pathlib import Path

import pytest

from dfir.console import runs
from dfir.console.runs import RunManager, StartError, control_dir

SRC = str(Path(__file__).resolve().parents[2] / "src")

FAKE = '''
import os, sys, time

def app(argv):
    out = os.environ["FAKE_OUT"]
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\\n".join(argv))
    mode = os.environ.get("FAKE_MODE")
    if mode == "fail":
        print("error: evidence path not found", file=sys.stderr)
        sys.exit(2)
    if mode == "busy":
        print("error: case is being processed by PID 1", file=sys.stderr)
        sys.exit(2)
    if mode == "quick":
        return 0
    if argv and argv[0] == "run":
        try:
            while True:
                time.sleep(0.05)
        except KeyboardInterrupt:
            with open(out + ".stop", "w", encoding="utf-8") as fh:
                fh.write("stopped")
            return 130
    return 0
'''


@pytest.fixture
def env(tmp_path, monkeypatch):
    mods = tmp_path / "mods"
    mods.mkdir()
    (mods / "fakerun.py").write_text(FAKE, encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(mods) + os.pathsep + SRC)
    monkeypatch.setenv("FAKE_OUT", str(tmp_path / "argv.txt"))
    monkeypatch.delenv("FAKE_MODE", raising=False)
    managers = []

    def make(**kw):
        kw.setdefault("runtime_dir", tmp_path / "rt")
        kw.setdefault("target", "fakerun:app")
        kw.setdefault("holder", lambda d: None)
        (tmp_path / "rt").mkdir(exist_ok=True)
        m = RunManager(**kw)
        managers.append(m)
        return m

    yield tmp_path, make
    for m in managers:
        for p in list(m._procs.values()):
            if p.poll() is None:
                p.kill()
            try:
                p.wait(timeout=10)
            except Exception:
                pass


def _wait(pred, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def _case(tmp_path, name="c1"):
    d = tmp_path / name
    d.mkdir(exist_ok=True)
    return d


def test_start_spawns_and_stop_interrupts(env):
    tmp_path, make = env
    m = make(wait_s=1.0)
    case = _case(tmp_path)
    ev = tmp_path / "ev.bin"
    ev.write_bytes(b"x")
    assert m.start(case, "CASE-1", [ev], "look at it") is None
    rec = m.live(case)
    assert rec is not None
    assert _wait(lambda: (tmp_path / "argv.txt").exists())
    argv = (tmp_path / "argv.txt").read_text(encoding="utf-8").splitlines()
    assert argv[0] == "run"
    assert str(ev) in argv
    assert "--case-dir" in argv and "--case" in argv and "--brief" in argv
    assert "CASE-1" in argv
    proc = m._procs[m._reg_key(case)]
    assert _wait(lambda: len(m._launcher_pids(case, proc.pid)) == 1)
    d = control_dir(m.runtime_dir, case, next(iter(m._launcher_pids(case, proc.pid))))
    # evidence follows a `--` so it can never be parsed as an option
    assert argv.index("--") < argv.index(str(ev))
    m.stop(case)
    assert _wait(lambda: (tmp_path / "argv.txt.stop").exists(), 10)
    assert proc.wait(timeout=10) == 130
    assert m.live(case) is None
    assert _wait(lambda: not d.exists())


def test_dash_evidence_is_positional(env):
    tmp_path, make = env
    m = make(wait_s=0.5)
    case = _case(tmp_path)
    assert m.start(case, "C", [Path("--config=evil"), Path("-x")], "b") is None
    assert _wait(lambda: (tmp_path / "argv.txt").exists())
    argv = (tmp_path / "argv.txt").read_text(encoding="utf-8").splitlines()
    i = argv.index("--")
    assert argv[i + 1:] == ["--config=evil", "-x"]
    assert "--config=evil" not in argv[:i]


def test_stop_ignores_stale_armed_dir(env):
    tmp_path, make = env
    m = make(wait_s=0.5)
    case = _case(tmp_path)
    assert m.start(case, "C", [], "") is None
    stale = control_dir(m.runtime_dir, case, 99999)
    stale.mkdir()
    (stale / "armed").write_text(json.dumps({"pid": 99999, "ppid": 99998}), encoding="utf-8")
    proc = m._procs[m._reg_key(case)]
    assert _wait(lambda: len(m._launcher_pids(case, proc.pid)) == 1)
    m.stop(case)
    assert _wait(lambda: (tmp_path / "argv.txt.stop").exists(), 10)
    assert proc.wait(timeout=10) == 130
    assert not stale.exists()


def test_nul_in_path_is_400(env):
    tmp_path, make = env
    m = make()
    with pytest.raises(StartError) as ei:
        m.start(_case(tmp_path), "C", [Path("a\x00b")], "")
    assert ei.value.status == 400
    assert not list((tmp_path / "rt").glob("brief-*"))


def test_second_start_is_409(env):
    tmp_path, make = env
    m = make(wait_s=0.5)
    case = _case(tmp_path)
    assert m.start(case, "C", [], "") is None
    with pytest.raises(StartError) as ei:
        m.start(case, "C", [], "")
    assert ei.value.status == 409


def test_max_runs(env):
    tmp_path, make = env
    m = make(wait_s=0.5, max_runs=1)
    assert m.start(_case(tmp_path, "a"), "A", [], "") is None
    assert m.running_count() == 1
    with pytest.raises(StartError) as ei:
        m.start(_case(tmp_path, "b"), "B", [], "")
    assert ei.value.status == 409


def test_quick_failure_maps_status(env, monkeypatch):
    tmp_path, make = env
    m = make(wait_s=8.0)
    monkeypatch.setenv("FAKE_MODE", "fail")
    with pytest.raises(StartError) as ei:
        m.start(_case(tmp_path, "a"), "A", [], "")
    assert ei.value.status == 400
    assert "evidence path not found" in ei.value.detail
    monkeypatch.setenv("FAKE_MODE", "busy")
    with pytest.raises(StartError) as ei:
        m.start(_case(tmp_path, "b"), "B", [], "")
    assert ei.value.status == 409


def test_stop_without_run_409(env):
    tmp_path, make = env
    m = make()
    with pytest.raises(StartError) as ei:
        m.stop(_case(tmp_path))
    assert ei.value.status == 409


def test_stop_foreign_run_409(env):
    tmp_path, make = env
    m = make(holder=lambda d: {"pid": os.getpid(), "run_id": "x"})
    with pytest.raises(StartError) as ei:
        m.stop(_case(tmp_path))
    assert ei.value.status == 409
    assert "not started from the console" in ei.value.detail


def test_holder_busy_409(env):
    tmp_path, make = env
    m = make(holder=lambda d: {"pid": 1, "run_id": "r"})
    with pytest.raises(StartError) as ei:
        m.start(_case(tmp_path), "C", [], "")
    assert ei.value.status == 409
    assert m._procs == {}


def test_quick_success_is_not_an_error(env, monkeypatch):
    """M1: a child that finishes with code 0 inside the wait window is a successful start."""
    tmp_path, make = env
    m = make(wait_s=8.0)
    monkeypatch.setenv("FAKE_MODE", "quick")
    assert m.start(_case(tmp_path), "C", [], "a brief") is None
    assert m.live(_case(tmp_path)) is None
    assert not list((tmp_path / "rt").glob("brief-*"))  # reaped: the brief file is gone


def _age(p: Path, days: float) -> None:
    t = time.time() - days * 86400
    os.utime(p, (t, t))


def test_runtime_files_are_pruned(env):
    """M4: brief-* and run-* files older than 7 days go at startup and at each start()."""
    tmp_path, make = env
    rt = tmp_path / "rt"
    rt.mkdir(exist_ok=True)
    old = [rt / "brief-abc-1.md", rt / "run-abc-1.log"]
    fresh = [rt / "brief-abc-2.md", rt / "run-abc-2.log"]
    other = rt / "other-file.txt"
    ctl = rt / "0123456789abcdef-4242"
    ctl.mkdir()
    (ctl / "armed").write_text("{}", encoding="utf-8")
    for p in old + fresh + [other]:
        p.write_text("x", encoding="utf-8")
    for p in old + [other, ctl, ctl / "armed"]:
        _age(p, 8)
    m = make(wait_s=0.5)
    assert [p.exists() for p in old] == [False, False]
    assert all(p.exists() for p in fresh) and other.exists() and (ctl / "armed").exists()

    later = rt / "run-abc-3.log"
    later.write_text("x", encoding="utf-8")
    _age(later, 8)
    assert m.start(_case(tmp_path), "C", [], "") is None
    assert not later.exists()
    assert (ctl / "armed").exists()


def test_brief_file_removed_after_child_exits(env):
    """M4: a run's brief file is deleted once its child has exited and been reaped."""
    tmp_path, make = env
    m = make(wait_s=0.5)
    case = _case(tmp_path)
    assert m.start(case, "C", [], "the brief") is None
    assert len(list((tmp_path / "rt").glob("brief-*"))) == 1
    proc = m._procs[m._reg_key(case)]
    assert _wait(lambda: len(m._launcher_pids(case, proc.pid)) == 1)
    m.stop(case)
    assert proc.wait(timeout=10) == 130
    assert m.live(case) is None
    assert not list((tmp_path / "rt").glob("brief-*"))
    assert list((tmp_path / "rt").glob("run-*"))  # the run log stays for diagnosis


def test_quick_failure_removes_brief(env, monkeypatch):
    tmp_path, make = env
    m = make(wait_s=8.0)
    monkeypatch.setenv("FAKE_MODE", "fail")
    with pytest.raises(StartError):
        m.start(_case(tmp_path), "C", [], "the brief")
    assert not list((tmp_path / "rt").glob("brief-*"))


def test_lock_holder_without_caselock(tmp_path, monkeypatch):
    monkeypatch.setattr(runs, "CaseLock", None)
    assert runs.lock_holder(tmp_path) is None
    assert runs.lock_supported() is False
