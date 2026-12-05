from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

import psutil
import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent / "pipeline"))
sys.path.insert(0, str(Path(__file__).parent))

from dfir import cli  # noqa: E402
from dfir.case import Case, CaseBusy, CaseLock  # noqa: E402
from dfir.cli import app  # noqa: E402
from dfir.intake.manifest import EvidenceItem, Manifest  # noqa: E402


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _dead_pid() -> int:
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    return p.pid


def _write_lock(case: Case, **kw) -> Path:
    rec = {"pid": os.getpid(), "started_utc": _iso(datetime.now(timezone.utc).timestamp()),
           "run_id": "old", "host": socket.gethostname()}
    rec.update(kw)
    p = case.state_dir / "run.lock"
    p.write_text(json.dumps(rec), encoding="utf-8")
    return p


@pytest.fixture
def case(tmp_path):
    return Case.at(tmp_path / "c")


def test_acquire_writes_record_and_release_removes(case):
    lock = CaseLock(case.dir, "r1")
    with lock:
        rec = json.loads((case.state_dir / "run.lock").read_text(encoding="utf-8"))
        assert set(rec) == {"pid", "started_utc", "run_id", "host"}
        assert rec["pid"] == os.getpid() and rec["run_id"] == "r1"
        assert CaseLock.holder(case.dir)["run_id"] == "r1"
    assert not (case.state_dir / "run.lock").exists()
    assert CaseLock.holder(case.dir) is None


def test_live_holder_blocks_second_run(case):
    with CaseLock(case.dir, "r1"):
        with pytest.raises(CaseBusy) as ei:
            CaseLock(case.dir, "r2").acquire()
        assert f"case is being processed by PID {os.getpid()} since " in str(ei.value)
        assert (case.state_dir / "run.lock").exists()  # the loser did not remove it


def test_dead_pid_is_taken_over(case):
    _write_lock(case, pid=_dead_pid(), run_id="dead")
    lock = CaseLock(case.dir, "r2")
    with lock:
        assert lock.stale["run_id"] == "dead"
        assert CaseLock.holder(case.dir)["run_id"] == "r2"
    assert not list(case.state_dir.glob("run.lock*"))


def test_reused_pid_is_stale(case):
    # our own pid, but the lock claims to have been written long before this process started
    ts = psutil.Process(os.getpid()).create_time() - 3600
    _write_lock(case, started_utc=_iso(ts), run_id="old")
    lock = CaseLock(case.dir, "r2").acquire()
    assert lock.stale["run_id"] == "old"
    lock.release()


def test_torn_lock_young_is_busy_old_is_stale(case):
    p = case.state_dir / "run.lock"
    p.write_text("", encoding="utf-8")
    with pytest.raises(CaseBusy):
        CaseLock(case.dir, "r2").acquire()
    old = p.stat().st_mtime - 60
    os.utime(p, (old, old))
    lock = CaseLock(case.dir, "r2").acquire()
    assert lock.stale == {}
    lock.release()


def test_release_leaves_a_lock_that_is_not_ours(case):
    lock = CaseLock(case.dir, "r1").acquire()
    _write_lock(case, pid=os.getpid() + 1, run_id="other")
    lock.release()
    assert json.loads((case.state_dir / "run.lock").read_text(encoding="utf-8"))["run_id"] == "other"


def test_two_racers_on_a_stale_lock_one_wins(case):
    _write_lock(case, pid=_dead_pid(), run_id="dead")
    results: list = []
    barrier = threading.Barrier(2)

    def go(name):
        barrier.wait()
        lk = CaseLock(case.dir, name)
        try:
            lk.acquire()
            results.append(("won", name))
        except CaseBusy:
            results.append(("busy", name))

    ts = [threading.Thread(target=go, args=(n,)) for n in ("a", "b")]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(r[0] for r in results) == ["busy", "won"]


def test_manifest_save_is_atomic(tmp_path, monkeypatch):
    p = tmp_path / "manifest.json"
    Manifest([]).save(p)
    before = p.read_text(encoding="utf-8")
    import dfir.case as c

    def boom(src, dst):
        raise OSError("crash before replace")

    monkeypatch.setattr(c.os, "replace", boom)
    m = Manifest([])
    m.log_ids = {"x": {"size": 1}}
    with pytest.raises(OSError):
        m.save(p)
    assert p.read_text(encoding="utf-8") == before  # old manifest intact
    monkeypatch.undo()
    m.save(p)
    assert Manifest.load(p).log_ids == {"x": {"size": 1}}
    assert not list(tmp_path.glob("*.tmp"))


# -- CLI ---------------------------------------------------------------------

def _cli_env(tmp_path, monkeypatch):
    import test_cli_e2e as e2e
    return e2e


def test_cli_live_lock_exit_2_and_nothing_written(tmp_path, monkeypatch):
    e2e = _cli_env(tmp_path, monkeypatch)
    ev = tmp_path / "e" / "disk.dd"
    ev.parent.mkdir()
    ev.write_bytes(b"\x00" * 510 + b"\x55\xaa" + b"\x00" * 512)
    cfg = e2e._config(tmp_path / "config", tmp_path / "h.exe")
    folder = tmp_path / "cases" / "t"
    c = Case.at(folder)
    c.write_meta({"layout": 2})
    with CaseLock(c.dir, "holder"):
        res = CliRunner().invoke(app, ["run", "--config", str(cfg), "--case-dir", str(folder), str(ev)])
        assert res.exit_code == 2
        assert "case is being processed by PID" in res.output
        assert not c.activity_path.exists() and c.meta() == {"layout": 2}
        assert (c.state_dir / "run.lock").exists()


def test_cli_releases_lock_on_crash_and_logs_stale_takeover(tmp_path, monkeypatch):
    e2e = _cli_env(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    ev = tmp_path / "e" / "disk.dd"
    ev.parent.mkdir()
    ev.write_bytes(b"\x00" * 510 + b"\x55\xaa" + b"\x00" * 512)
    cfg = e2e._config(tmp_path / "config", tmp_path / "h.exe")
    folder = tmp_path / "cases" / "t"
    c = Case.at(folder)
    c.write_meta({"layout": 2})
    _write_lock(c, pid=_dead_pid(), run_id="dead")

    def boom(*a, **k):
        raise RuntimeError("crash")

    monkeypatch.setattr(cli, "_execute", boom)
    res = CliRunner().invoke(app, ["run", "--config", str(cfg), "--case-dir", str(folder), str(ev)])
    assert res.exit_code == 1
    assert not (c.state_dir / "run.lock").exists()
    recs = [json.loads(l) for l in c.activity_path.read_text(encoding="utf-8").splitlines()]
    assert any(r.get("action") == "stale_lock_taken" or r.get("kind") == "stale_lock_taken" for r in recs)
