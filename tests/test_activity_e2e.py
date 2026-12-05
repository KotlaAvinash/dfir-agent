"""End-to-end activity logging for `dfir run`: phases, identification, preservation, failure, reruns."""
import hashlib
import json

import pytest

from test_cli_e2e import _good_model, _router, _run, env  # noqa: F401  (env is a fixture)

from dfir import cli


def load_activity(case_dir):
    out = []
    for ln in (case_dir / "logs" / "activity.jsonl").read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out


def custody_lines(case_dir):
    return [json.loads(l) for l in (case_dir / "01_evidence" / "custody.log").read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def run_cli_fake(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", "--brief", str(brief), str(ev))
    assert res.exit_code == 0, res.output
    return tmp_path / "cases" / "t 1", res


def test_phases_and_identification_logged(run_cli_fake):
    case_dir, _ = run_cli_fake
    recs = load_activity(case_dir)
    kinds = [(r["phase"], r["kind"]) for r in recs]
    for ph in ["identification", "preservation", "examination", "analysis", "reporting"]:
        assert (ph, "phase_started") in kinds and (ph, "phase_finished") in kinds
    ident = [r for r in recs if r["phase"] == "identification" and r["action"] == "identify"]
    assert ident and ident[0]["details"]["kind"] and ident[0]["details"]["playbook"] is not None
    assert ident[0]["evidence_id"] == "E001" and "→" in ident[0]["message"]
    assert {"kind", "encrypted", "notes", "playbook", "status", "size", "segments"} <= set(ident[0]["details"])
    assert recs[-1]["kind"] == "run_finished" and recs[-1]["status"] == "done"
    assert recs[-1]["details"] == {"exit_code": 0}
    opened = [r for r in recs if r["kind"] == "case_opened"][0]
    assert [o["file"] for o in opened["outputs"]] == ["brief.md", "case.json"]
    assert [o["format"] for o in opened["outputs"]] == ["md", "json"]
    assert len(opened["inputs"]) == 1 and list(opened["inputs"][0]) == ["path"]
    assert opened["inputs"][0]["path"].endswith("disk.dd")
    assert ident[0]["inputs"] == [{"path": ident[0]["inputs"][0]["path"], "evidence_id": "E001"}]
    step = [r for r in recs if r["phase"] == "examination" and r["kind"] == "step_finished"
            and r["action"] == "ok"]
    assert step and step[0]["status"] == "done" and step[0]["tool"] == "fake"
    assert step[0]["details"]["rows_loaded"] == 3
    assert any(r["kind"] == "run_started" for r in recs)
    man = [r for r in recs if r["kind"] == "artifact_written" and r["phase"] == "identification" and r["action"] == "manifest"]
    assert man and man[0]["outputs"][0]["format"] == "json"
    idf = [r for r in recs if r["phase"] == "identification" and r["kind"] == "phase_finished"][0]
    assert idf["details"] == {"items": 1, "routed": 1, "unsupported": 0, "encrypted": 0}
    lines = [l for l in custody_lines(case_dir) if l["action"] in
             {"case_opened", "intake", "hash", "evidence_changed", "stage_failed", "report", "parse"}]
    assert {l["action"] for l in lines} >= {"case_opened", "intake", "report", "parse"}
    for line in lines:
        assert "activity_seq" in line
    seqs = {r["seq"] for r in recs}
    assert all(l["activity_seq"] in seqs for l in lines)
    rep = [l for l in lines if l["action"] == "report"][0]
    owner = [r for r in recs if r["seq"] == rep["activity_seq"]][0]
    assert owner["kind"] == "artifact_written" and owner["outputs"][0]["file"] == "report.md"


def test_unsupported_item_hash_logged_under_preservation(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    txt = tmp_path / "evidence dir" / "notes.txt"
    txt.write_text("just some text\n", encoding="utf-8")
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(txt)).exit_code == 0
    recs = load_activity(tmp_path / "cases" / "t 1")
    h = [r for r in recs if r["phase"] == "preservation" and r["action"] == "hash"
         and r["kind"] == "step_finished"]
    assert len(h) == 1
    sha = hashlib.sha256(txt.read_bytes()).hexdigest()
    assert h[0]["details"]["sha256"] == sha and h[0]["details"]["segments"] == 1
    assert h[0]["details"]["bytes"] == txt.stat().st_size and h[0]["actor"] == "tool:dfir-hash"
    assert h[0]["inputs"] == [{"path": str(txt.resolve()), "evidence_id": "E001"}]
    hl = [l for l in custody_lines(tmp_path / "cases" / "t 1") if l["action"] == "hash"]
    assert hl[0]["activity_seq"] == h[0]["seq"]


def test_stage_failure_is_logged(env, monkeypatch):
    tmp_path, ev, brief, cfg = env

    def explode(*a, **k):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(cli, "run_pipeline", explode)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    recs = load_activity(tmp_path / "cases" / "t 1")
    f = [r for r in recs if r["kind"] == "stage_failed"]
    assert len(f) == 1 and f[0]["status"] == "failed" and "kaboom" in f[0]["error"]
    assert f[0]["phase"] == "examination" and f[0]["action"] == "pipeline"
    assert recs[-1]["kind"] == "run_finished"


def test_run_finished_lands_on_exit_1(env, monkeypatch):
    tmp_path, ev, brief, cfg = env

    def boom(*a, **k):
        raise RuntimeError("no report")
    monkeypatch.setattr(cli, "write_report", boom)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 1
    last = load_activity(tmp_path / "cases" / "t 1")[-1]
    assert last["kind"] == "run_finished" and last["status"] == "failed"
    assert last["details"] == {"exit_code": 1}


def test_rerun_new_run_id_seq_continues(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    recs = load_activity(tmp_path / "cases" / "t 1")
    seqs = [r["seq"] for r in recs]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    run_ids = [r["run_id"] for r in recs if r["kind"] == "run_started"]
    assert len(run_ids) == 2 and run_ids[0] != run_ids[1]
    assert {r["run_id"] for r in recs} == set(run_ids)


def test_log_write_failure_adds_one_limitation(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    from dfir import activity
    monkeypatch.setattr(activity.ActivityLog, "_append",
                        lambda self, p, l: (_ for _ in ()).throw(OSError("disk full")))
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    lims = (tmp_path / "cases" / "t 1" / "07_reports" / "final" / "report.md").read_text(
        encoding="utf-8").split("## Limitations", 1)[1]
    assert lims.count("activity log write failed: disk full") == 1


def test_every_case_file_is_declared(run_cli_fake):
    case_dir, _ = run_cli_fake
    recs = load_activity(case_dir)
    assert not [r for r in recs if r["action"] == "inventory"], "undeclared files: see inventory record"
    logged = {o["path"] for r in recs for o in (r["outputs"] or [])}
    for p in case_dir.rglob("*"):
        if p.is_file() and p.name not in {"activity.jsonl"} and p.name not in {"phase.log", "phase.jsonl"} \
           and not p.name.endswith(".duckdb.wal"):
            assert str(p.resolve()) in logged, f"not in activity log: {p}"
    for name in ["activity_log.csv", "activity_log.md", "phase_logs.zip"]:
        assert (case_dir / "07_reports" / "final" / name).exists()
    exports = {r["outputs"][0]["file"]: r for r in recs if r["kind"] == "artifact_written"
               and r["outputs"] and r["outputs"][0]["file"] in
               {"activity_log.csv", "activity_log.md", "phase_logs.zip"}}
    assert {k: v["outputs"][0]["format"] for k, v in exports.items()} == {
        "activity_log.csv": "csv", "activity_log.md": "md", "phase_logs.zip": "zip"}
    assert all(v["outputs"][0]["sha256"] and v["phase"] == "reporting" for v in exports.values())
    logs = [r for r in recs if r["action"] == "logs"]
    assert len(logs) == 1
    files = {o["file"] for o in logs[0]["outputs"]}
    assert {"phase.log", "phase.jsonl", "custody.log"} <= files
    assert sum(o["file"] == "phase.log" for o in logs[0]["outputs"]) == 5
    assert any(o["file"].startswith("lead-") for o in logs[0]["outputs"])
    assert logs[0]["details"]["point_in_time"] is True and "custody.log" in logs[0]["details"]["note"]
    pit = {o["file"] for o in logs[0]["outputs"] if o.get("point_in_time")}
    assert sorted(o["file"] for o in logs[0]["outputs"] if o.get("point_in_time")) == [
        "custody.log", "phase.jsonl", "phase.log"] and pit
    db = [r for r in recs if r["kind"] == "artifact_written" and r["action"] == "db"]
    assert len(db) == 1 and db[0]["outputs"][0]["format"] == "duckdb" and db[0]["phase"] == "reporting"
    dbf = case_dir / "_system" / "case.duckdb"  # hashed after the last connection closed: describes the final file
    assert db[0]["outputs"][0]["sha256"] == hashlib.sha256(dbf.read_bytes()).hexdigest()
    assert db[0]["outputs"][0]["size_bytes"] == dbf.stat().st_size
    assert db[0]["seq"] > max(r["seq"] for r in recs if r["kind"] == "finding_verified" or
                              (r["action"] == "write" and r["actor"] == "system:report"))
    state = [r for r in recs if r["action"] == "state"]
    assert len(state) == 1 and {o["file"] for o in state[0]["outputs"]} >= {"steps.json", "lead.json"}
    assert recs[-1]["kind"] == "run_finished"
    for ph in ["1-identification", "2-preservation", "3-examination", "4-analysis", "5-reporting"]:
        assert (case_dir / "logs" / ph / "phase.log").is_file()


def test_inventory_record_for_stray_file(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    case_dir = tmp_path / "cases" / "t 1"
    case_dir.mkdir(parents=True)
    (case_dir / "case.json").write_text('{"layout": 2}', encoding="utf-8")  # an existing case
    (case_dir / "stray.bin").write_bytes(b"x")
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    recs = load_activity(case_dir)
    inv = [r for r in recs if r["action"] == "inventory"]
    assert len(inv) == 1 and inv[0]["details"] == {"undeclared": True}
    assert [o["file"] for o in inv[0]["outputs"]] == ["stray.bin"] and inv[0]["outputs"][0]["undeclared"]
    assert recs[-2] is inv[0] and recs[-1]["kind"] == "run_finished"


def test_rerun_appends_phase_logs_with_run_header(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    case_dir = tmp_path / "cases" / "t 1"
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    first = {ph: (ph / "phase.log").read_text(encoding="utf-8") for ph in (case_dir / "logs").iterdir() if ph.is_dir()}
    assert len(first) == 5
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    recs = load_activity(case_dir)
    run_ids = [r["run_id"] for r in recs if r["kind"] == "run_started"]
    for ph, before in first.items():
        text = (ph / "phase.log").read_text(encoding="utf-8")
        assert text.startswith(before), ph
        heads = [ln for ln in text.splitlines() if ln.startswith("===== run ")]
        assert [h.split()[2] for h in heads] == run_ids, ph
    reused = [r for r in recs if r["run_id"] == run_ids[1] and r["kind"] == "step_finished"
              and r["action"] == "ok"]
    assert len(reused) == 1 and reused[0]["status"] == "done"
    assert reused[0]["message"] == "reused from earlier run" and reused[0]["evidence_id"] == "E001"
    assert reused[0]["phase"] == "examination" and reused[0]["actor"] == "tool:ok_parser"
    assert not [r for r in recs if r["action"] == "inventory"]


def test_db_declared_when_report_fails(env, monkeypatch):
    tmp_path, ev, brief, cfg = env

    def boom(*a, **k):
        raise RuntimeError("no report")
    monkeypatch.setattr(cli, "write_report", boom)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 1
    case_dir = tmp_path / "cases" / "t 1"
    db = [r for r in load_activity(case_dir) if r["action"] == "db"]
    assert len(db) == 1 and db[0]["outputs"][0]["sha256"] == hashlib.sha256(
        (case_dir / "_system" / "case.duckdb").read_bytes()).hexdigest()


# --- final review fixes ------------------------------------------------------------------

def _open_starts(recs):
    ends = {r["action_id"] for r in recs if r["action_id"] != r["seq"]}
    return [r for r in recs if r["status"] == "started" and r["seq"] not in ends]


# Files whose content legitimately continues after the record that declares them (M1). They
# are flagged ``point_in_time`` in that record; every other logged file must still match.
POINT_IN_TIME = {"CASE_README.md", "logs/5-reporting/phase.log", "logs/5-reporting/phase.jsonl", "01_evidence/custody.log",
                 "01_evidence/evidence_register.csv",
                 "07_reports/final/activity_log.csv", "07_reports/final/activity_log.md", "07_reports/final/phase_logs.zip"}


def test_latest_logged_hash_matches_every_file(env, monkeypatch):
    """I1/M1: for every logged output, the latest logged sha256 is the file's current sha256,
    except the documented point-in-time files. Exercises all three manifest saves (intake,
    the pipeline hash step, hashing an item without playbook) over two runs."""
    from dfir.pipeline import runner
    from dfir.pipeline.playbooks import Playbook, PlaybookStep
    tmp_path, ev, brief, cfg = env
    monkeypatch.setattr(runner, "load_playbook", lambda name, **kw: Playbook(
        name, [PlaybookStep("hash", "hash"), PlaybookStep("ok", "ok_parser")]))
    txt = tmp_path / "evidence dir" / "notes.txt"
    txt.write_text("just some text\n", encoding="utf-8")
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    case_dir = tmp_path / "cases" / "t 1"
    for _ in range(2):
        assert _run(cfg, "--case-dir", "cases/t 1", "--brief", str(brief), str(ev), str(txt)).exit_code == 0
        recs = load_activity(case_dir)
        latest: dict = {}
        for r in recs:
            for o in r["outputs"] or []:
                latest[o["path"]] = o
        flagged = {p for p, o in latest.items() if o.get("point_in_time")}
        assert {str((case_dir / f).resolve()) for f in POINT_IN_TIME} == flagged
        for path, o in latest.items():
            if path in flagged:
                continue
            data = open(path, "rb").read()
            assert o["sha256"] == hashlib.sha256(data).hexdigest(), path
            assert o["md5"] == hashlib.md5(data).hexdigest(), path
        man = [r for r in recs if r["action"] == "manifest" and r["kind"] == "artifact_written"]
        assert {r["phase"] for r in man} == {"identification", "preservation"}
    pit = [r for r in recs if any(o.get("point_in_time") for o in r["outputs"] or [])]
    assert pit and all(r["details"].get("point_in_time") for r in pit)


def test_keyboard_interrupt_closes_open_phases_as_interrupted(env, monkeypatch):
    """I2: Ctrl-C finishes still-open phases as interrupted (not failed); no open starts."""
    tmp_path, ev, brief, cfg = env

    def ctrl_c(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "run_pipeline", ctrl_c)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code != 0
    recs = load_activity(tmp_path / "cases" / "t 1")
    assert not _open_starts(recs)
    fin = {r["phase"]: r["status"] for r in recs if r["kind"] == "phase_finished"}
    assert fin["identification"] == "done"
    assert fin["preservation"] == "interrupted" and fin["examination"] == "interrupted"
    assert recs[-1]["kind"] == "run_finished" and recs[-1]["status"] == "interrupted"


def test_interrupt_during_lead_has_no_orphan_reporting_records(env, monkeypatch):
    """M3: the DB record written on the way out goes under 'system' when reporting never began."""
    tmp_path, ev, brief, cfg = env

    def ctrl_c(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "run_lead", ctrl_c)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code != 0
    case_dir = tmp_path / "cases" / "t 1"
    recs = load_activity(case_dir)
    assert not _open_starts(recs)
    assert not [r for r in recs if r["phase"] == "reporting"]
    assert not (case_dir / "logs" / "5-reporting").exists()
    db = [r for r in recs if r["action"] == "db"]
    assert len(db) == 1 and db[0]["phase"] == "system"
    assert {r["phase"]: r["status"] for r in recs if r["kind"] == "phase_finished"}["analysis"] == "interrupted"


def test_export_stage_writes_declared_csvs(run_cli_fake):
    case_dir, _ = run_cli_fake
    tl = case_dir / "05_timeline" / "super-timeline.csv"
    idx = case_dir / "03_parsed" / "_index.csv"
    assert tl.is_file() and idx.is_file()
    logged = {o["path"] for r in load_activity(case_dir)
              if r["action"] in ("parsed", "parsed_index", "timeline") for o in (r["outputs"] or [])}
    assert str(tl.resolve()) in logged and str(idx.resolve()) in logged
