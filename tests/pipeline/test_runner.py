import hashlib
import json

import pytest

import fake_parsers  # noqa: F401  (registers test parsers)
from dfir.case import Case
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.pipeline import runner
from dfir.pipeline.base import get_parser
from dfir.pipeline.playbooks import load_playbook
from dfir.pipeline.runner import run_pipeline
from dfir.settings import Settings
from dfir.store.schema import open_store


def _write_pb(d, name, steps):
    lines = [f"name: {name}", "steps:"]
    for sid, parser, needs in steps:
        lines += [f"  - id: {sid}", f"    parser: {parser}", f"    needs: [{', '.join(needs)}]", "    tier: fast"]
    (d / f"{name}.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture
def env(tmp_path, monkeypatch):
    pbdir = tmp_path / "pb"
    pbdir.mkdir()
    real = load_playbook
    monkeypatch.setattr(runner, "load_playbook", lambda n: real(n, dirs=[pbdir]))
    case = Case.open(tmp_path / "cases with space", "C1")
    ev = tmp_path / "ev dir" / "disk.dd"
    ev.parent.mkdir()
    ev.write_bytes(b"hello evidence")
    item = EvidenceItem("E001", ev, playbook="t", size=ev.stat().st_size)
    manifest = Manifest([item])
    manifest.save(case.manifest_path)
    settings = Settings(workers=2, tools={}, step_timeout_s=60)
    con = open_store(case.db_path)
    return case, manifest, settings, con, pbdir, ev


def _count(con):
    return con.execute("select count(*) from events").fetchone()[0]


def test_failed_step_does_not_stop_others(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("boom", "boom_parser", []),
                           ("after_boom", "after_parser", ["boom"])])
    recs = run_pipeline(case, manifest, settings, con)
    assert {r.step_id: r.status for r in recs} == {"ok": "done", "boom": "failed", "after_boom": "skipped"}
    assert "boom" in next(r for r in recs if r.step_id == "after_boom").notes[0]
    assert _count(con) == 3


def test_rerun_skips_done_and_no_duplicates(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("boom", "boom_parser", [])])
    run_pipeline(case, manifest, settings, con)
    recs = run_pipeline(case, manifest, settings, con)
    assert {r.step_id: r.status for r in recs} == {"ok": "done", "boom": "failed"}
    assert _count(con) == 3
    lines = [json.loads(l) for l in case.custody_path.read_text(encoding="utf-8").splitlines()]
    assert sum(1 for l in lines if l["args"][0] == "ok") == 1
    assert sum(1 for l in lines if l["args"][0] == "boom") == 2  # failed step retried


def test_dep_artifacts_restored_on_rerun(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("after", "after_parser", ["ok"])])
    run_pipeline(case, manifest, settings, con)
    assert case.load_state("artifacts")["E001"]["after"] == {"dep": {"ok": {"n": 3}}}


def test_hash_step_updates_manifest(env):
    case, manifest, settings, con, pbdir, ev = env
    _write_pb(pbdir, "t", [("hash", "hash", [])])
    recs = run_pipeline(case, manifest, settings, con)
    assert recs[0].status == "done"
    loaded = Manifest.load(case.manifest_path)
    assert loaded.get("E001").sha256 == hashlib.sha256(ev.read_bytes()).hexdigest()
    assert loaded.get("E001").md5 == hashlib.md5(ev.read_bytes()).hexdigest()


def test_unknown_parser_fails_step_not_run(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("x", "nope_parser", []), ("y", "ok_parser", ["x"])])
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["ok"].status == "done"
    assert recs["x"].status == "failed" and recs["x"].notes == ["unknown parser nope_parser"]
    assert recs["y"].status == "skipped"


def test_timeout_marks_failed_and_continues(env):
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 1
    _write_pb(pbdir, "t", [("slow", "sleep_parser", []), ("ok", "ok_parser", [])])
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["slow"].status == "failed" and recs["slow"].notes == ["timeout after 1s"]
    assert recs["ok"].status == "done"


def test_item_without_playbook_has_no_steps(env):
    case, manifest, settings, con, pbdir, _ = env
    manifest.items[0].playbook = None
    assert run_pipeline(case, manifest, settings, con) == []


def test_default_playbook_loads():
    pb = load_playbook("windows_disk")
    assert [s.id for s in pb.steps] == ["hash", "dissect_evtx_extract", "dissect_windows", "hayabusa"]
    assert pb.steps[3].needs == ["dissect_evtx_extract"]
    assert pb.steps[0].timeout_s is None  # hashing a huge image is never killed
    assert pb.steps[1].timeout_s == runner.USE_SETTINGS
    import dfir.parsers  # noqa: F401
    assert get_parser("hash").name == "hash"
    assert get_parser("dissect_evtx_extract").name == "dissect_evtx_extract"


def _add_item(manifest, tmp_path, eid="E002"):
    ev = tmp_path / f"{eid}.dd"
    ev.write_bytes(b"x" + eid.encode())
    manifest.items.append(EvidenceItem(eid, ev, playbook="t", size=ev.stat().st_size))


def test_queued_steps_do_not_time_out_while_waiting(env):
    import time
    case, manifest, settings, con, pbdir, _ = env
    settings.workers, settings.step_timeout_s = 1, 4
    _write_pb(pbdir, "t", [(f"s{i}", "sleep2_parser", []) for i in range(3)])
    recs = run_pipeline(case, manifest, settings, con)
    assert [r.status for r in recs] == ["done"] * 3


def test_hung_step_killed_promptly(env):
    import multiprocessing as mp
    import time
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 2
    _write_pb(pbdir, "t", [("hang", "hang_parser", []), ("ok", "ok_parser", [])])
    t0 = time.monotonic()
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert time.monotonic() - t0 < 45
    assert recs["hang"].status == "failed" and recs["hang"].notes == ["timeout after 2s"]
    assert recs["ok"].status == "done"
    assert mp.active_children() == []


def test_worker_crash_isolated(env, tmp_path):
    case, manifest, settings, con, pbdir, _ = env
    _add_item(manifest, tmp_path)
    _write_pb(pbdir, "t", [("crash", "crash_parser", []), ("ok", "ok_parser", []),
                           ("dep", "after_parser", ["crash"])])
    recs = {(r.evidence_id, r.step_id): r for r in run_pipeline(case, manifest, settings, con)}
    for eid in ("E001", "E002"):
        assert recs[(eid, "crash")].status == "failed"
        assert recs[(eid, "crash")].notes == ["worker crashed (exitcode 3)"]
        assert recs[(eid, "ok")].status == "done"
        assert recs[(eid, "dep")].status == "skipped"
    assert _count(con) == 6


def test_two_items_same_playbook(env, tmp_path):
    case, manifest, settings, con, pbdir, _ = env
    _add_item(manifest, tmp_path)
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("after", "after_parser", ["ok"])])
    recs = run_pipeline(case, manifest, settings, con)
    assert len(recs) == 4 and all(r.status == "done" for r in recs)
    assert con.execute("select count(distinct evidence_id) from events").fetchone()[0] == 2
    assert _count(con) == 6


def _custody(case):
    return [json.loads(l) for l in case.custody_path.read_text(encoding="utf-8").splitlines()]


def test_custody_parse_records_are_complete(env):
    # Regression (I4): parse records lacked evidence id, command line and timestamps,
    # and the disk image hash never reached custody.
    case, manifest, settings, con, pbdir, ev = env
    _write_pb(pbdir, "t", [("hash", "hash", []), ("ok", "ok_parser", []), ("x", "nope_parser", []),
                           ("boom", "boom_parser", [])])
    run_pipeline(case, manifest, settings, con)
    recs = _custody(case)
    parse = {r["args"][0]: r for r in recs if r["action"] == "parse"}
    ok = parse["ok"]
    assert ok["evidence_id"] == "E001" and ok["tool"] == "fake" and ok["tool_version"] == "1.0"
    assert ok["command"] == ["fake-tool", "--in", str(ev)]
    assert ok["started_utc"].endswith("Z") and ok["finished_utc"] >= ok["started_utc"]
    assert parse["x"]["tool"] == "nope_parser" and parse["x"]["evidence_id"] == "E001"
    assert parse["boom"]["tool"] == "boom_parser" and parse["boom"]["started_utc"]
    assert "boom" in parse["boom"]["error"]
    sha = hashlib.sha256(ev.read_bytes()).hexdigest()
    h = [r for r in recs if r["action"] == "hash"]
    assert len(h) == 1 and h[0]["sha256"] == sha and h[0]["input_sha256"] == sha
    assert h[0]["md5"] == hashlib.md5(ev.read_bytes()).hexdigest() and h[0]["evidence_id"] == "E001"
    assert h[0]["command"] and h[0]["outputs"] == [f"sha256:{sha}", f"md5:{h[0]['md5']}"]


def _write_raw_pb(d, name, body):
    (d / f"{name}.yaml").write_text(f"name: {name}\nsteps:\n{body}", encoding="utf-8")


def test_step_timeout_override_and_null(env):
    # I5: per-step timeout_s (null = none) overrides settings.step_timeout_s.
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 1
    _write_raw_pb(pbdir, "t", "  - {id: nolimit, parser: sleep2_parser, timeout_s: null}\n"
                              "  - {id: longer, parser: sleep2_parser, timeout_s: 30}\n"
                              "  - {id: dflt, parser: sleep_parser}\n")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["nolimit"].status == "done" and recs["longer"].status == "done"
    assert recs["dflt"].status == "failed" and recs["dflt"].notes == ["timeout after 1s"]


def test_playbook_timeout_validation(tmp_path):
    _write_raw_pb(tmp_path, "b", "  - {id: a, parser: hash, timeout_s: -5}\n")
    with pytest.raises(ValueError, match="timeout_s"):
        load_playbook("b", dirs=[tmp_path])
    _write_raw_pb(tmp_path, "c", "  - {id: a, parser: hash, timeout_s: null}\n  - {id: b, parser: hash}\n")
    pb = load_playbook("c", dirs=[tmp_path])
    assert pb.steps[0].timeout_s is None and pb.steps[1].timeout_s == runner.USE_SETTINGS
