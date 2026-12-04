"""End-to-end tests for the `dfir` CLI (Typer app in dfir.cli)."""
import json
import os
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent / "pipeline"))  # spawned workers inherit sys.path
import fake_parsers  # noqa: E402,F401  (registers ok_parser / boom_parser)

from dfir import cli  # noqa: E402
from dfir.cli import app  # noqa: E402
from dfir.deps import ToolCheck  # noqa: E402
from dfir.intake.probe import ProbeResult  # noqa: E402
from dfir.llm.fake import FakeModel  # noqa: E402
from dfir.llm.router import Router  # noqa: E402
from dfir.llm.types import ModelError, ToolCall, Turn  # noqa: E402
from dfir.pipeline import runner  # noqa: E402
from dfir.pipeline.playbooks import Playbook, PlaybookStep  # noqa: E402

ALL_OK = [ToolCheck("python", True, "3.12"), ToolCheck("hayabusa", True, "help exit 0")]


def _config(d: Path, hayabusa: Path) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    (d / "settings.yaml").write_text(
        f"workers: 1\ntools:\n  hayabusa: '{hayabusa.as_posix()}'\n"
        "dissect_plugins_fast: []\nstep_timeout_s: 60\nagent_max_steps: 10\n", encoding="utf-8")
    (d / "models.yaml").write_text("roles:\n  lead:\n    - {provider: fake, model: f1}\n"
                                   "    - {provider: fake2, model: f2}\n", encoding="utf-8")
    return d


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ev = tmp_path / "evidence dir" / "disk.dd"
    ev.parent.mkdir()
    ev.write_bytes(b"\x00" * 510 + b"\x55\xaa" + b"\x00" * 512)  # MBR signature -> raw_disk
    brief = tmp_path / "brief.md"
    brief.write_text("Suspected intrusion on WS01", encoding="utf-8")
    cfg = _config(tmp_path / "config", tmp_path / "tools" / "hayabusa.exe")
    monkeypatch.setattr(runner, "load_playbook",
                        lambda name: Playbook(name, [PlaybookStep("ok", "ok_parser")]))
    monkeypatch.setattr(cli, "fix_missing", lambda settings: list(ALL_OK))
    monkeypatch.setattr(cli, "probe_disk", lambda item, timeout_s: ProbeResult("WS01", "windows", ["NtfsFilesystem"], None))
    return tmp_path, ev, brief, cfg


def _router(monkeypatch, factories):
    monkeypatch.setattr(cli, "make_router",
                        lambda config_dir: Router(Path(config_dir) / "models.yaml", factories=factories))


def _good_model():
    return FakeModel([
        Turn("", [ToolCall("c1", "record_finding", {
            "title": "Suspicious test event", "severity": "high", "confidence": "medium",
            "narrative": "Event 1 shows it.", "event_ids": [1]})], stop="tool_use"),
        Turn("Exec summary", stop="end"),
    ])


def _run(cfg, *args):
    return CliRunner().invoke(app, ["run", "--config", str(cfg), *args])


def _report(tmp_path, name="t 1") -> str:
    return (tmp_path / "cases" / name / "07_reports" / "final" / "report.md").read_text(encoding="utf-8")


def test_e2e_with_fake_parsers_and_model(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    before = ev.read_bytes()
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", "--brief", str(brief), str(ev))
    assert res.exit_code == 0, res.output
    md = _report(tmp_path)
    assert "Exec summary" in md and "## Findings" in md
    assert "Suspicious test event" in md
    case_dir = tmp_path / "cases" / "t 1"
    assert (case_dir / "00_brief" / "brief.md").read_text(encoding="utf-8") == "Suspected intrusion on WS01"
    assert str(case_dir / "07_reports" / "final" / "report.md") in res.stdout
    assert "[pipeline] E001 ok done" in res.stderr
    actions = [json.loads(l)["action"] for l in
               (case_dir / "01_evidence" / "custody.log").read_text(encoding="utf-8").splitlines()]
    assert actions[:2] == ["case_opened", "intake"] and "parse" in actions
    assert ev.read_bytes() == before  # evidence untouched


def test_model_error_still_writes_report(env, monkeypatch):
    tmp_path, ev, brief, cfg = env

    def boom(c):
        raise ModelError("provider down")
    _router(monkeypatch, {"fake": boom, "fake2": boom})
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    md = _report(tmp_path)
    lims = md.split("## Limitations", 1)[1]
    assert "Lead agent status: model_error" in lims and "provider down" in lims


def test_missing_evidence_exit_2(env):
    tmp_path, ev, brief, cfg = env
    res = _run(cfg, "--case-dir", "cases/t 1", str(tmp_path / "nope.E01"))
    assert res.exit_code == 2
    assert not (tmp_path / "cases" / "t 1").exists()


def test_missing_dependency_becomes_limitation(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    monkeypatch.setattr(cli, "fix_missing", lambda s: ALL_OK + [ToolCheck("hayabusa", False, "not found")])
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert "missing dependency hayabusa: not found" in _report(tmp_path).split("## Limitations", 1)[1]


def test_stage_exception_still_writes_report(env, monkeypatch):
    tmp_path, ev, brief, cfg = env

    def explode(*a, **k):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(cli, "run_pipeline", explode)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    lims = _report(tmp_path).split("## Limitations", 1)[1]
    assert "stage pipeline failed: RuntimeError: kaboom" in lims
    assert "Lead agent status: skipped: no data loaded" in lims  # nothing loaded -> lead skipped
    log = (tmp_path / "cases" / "t 1" / "01_evidence" / "custody.log").read_text(encoding="utf-8")
    assert "stage_failed" in log and "kaboom" in log


def test_unsupported_evidence_skips_lead(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    txt = tmp_path / "evidence dir" / "notes.txt"
    txt.write_text("just some text\n", encoding="utf-8")
    called = []
    _router(monkeypatch, {"fake": lambda c: called.append(1) or _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", str(txt))
    assert res.exit_code == 0, res.output
    lims = _report(tmp_path).split("## Limitations", 1)[1]
    assert "unsupported" in lims and "Lead agent status: skipped: no data loaded" in lims
    assert not called
    import hashlib
    sha = hashlib.sha256(txt.read_bytes()).hexdigest()
    md5 = hashlib.md5(txt.read_bytes()).hexdigest()
    md = _report(tmp_path)
    assert f"| {sha} | {md5} | unsupported |" in md and "pending" not in md.split("## Findings")[0]
    recs = [json.loads(l) for l in
            (tmp_path / "cases" / "t 1" / "01_evidence" / "custody.log").read_text(encoding="utf-8").splitlines()]
    h = [r for r in recs if r["action"] == "hash"]
    assert len(h) == 1 and h[0]["input_sha256"] == sha and h[0]["args"] == ["notes.txt"]


def test_hash_failure_is_a_limitation(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    txt = tmp_path / "evidence dir" / "notes.txt"
    txt.write_text("just some text\n", encoding="utf-8")

    def nope(paths):
        raise PermissionError("locked")
    monkeypatch.setattr(cli, "hash_files", nope)
    res = _run(cfg, "--case-dir", "cases/t 1", str(txt))
    assert res.exit_code == 0, res.output
    lims = _report(tmp_path).split("## Limitations", 1)[1]
    assert "hash E001 (notes.txt) failed: PermissionError: locked" in lims


def test_disk_item_not_hashed_at_intake(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    seen = []
    real = cli.hash_files
    monkeypatch.setattr(cli, "hash_files", lambda paths: seen.append(paths) or real(paths))
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    assert seen == []  # playbook items are hashed by the pipeline's hash step


@pytest.mark.parametrize("bad", ["../x", "a/b", ".."])
def test_unsafe_case_id_exit_2(env, bad):
    tmp_path, ev, brief, cfg = env
    res = _run(cfg, "--case", bad, "--cases-dir", "cases", str(ev))
    assert res.exit_code == 2
    assert "case" in res.stderr.lower()
    assert not (tmp_path / "cases").exists() and not (tmp_path / "x").exists()


def test_doctor_exit_codes(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    from dfir import doctor
    monkeypatch.setattr(doctor, "check_tools", lambda s: list(ALL_OK))
    res = CliRunner().invoke(app, ["doctor", "--config", str(cfg)])
    assert res.exit_code == 0, res.output
    assert "[OK] hayabusa" in res.stdout
    monkeypatch.setattr(doctor, "check_tools", lambda s: ALL_OK + [ToolCheck("hayabusa", False, "not found")])
    res = CliRunner().invoke(app, ["doctor", "--config", str(cfg)])
    assert res.exit_code == 1
    assert "[FAIL] hayabusa: not found" in res.stdout
    monkeypatch.setattr(doctor, "fix_missing", lambda s, allow_install=False: list(ALL_OK) if allow_install else pytest.fail("doctor --fix must allow install"))
    res = CliRunner().invoke(app, ["doctor", "--config", str(cfg), "--fix"])
    assert res.exit_code == 0, res.output


@pytest.mark.slow
@pytest.mark.skipif(not (os.environ.get("DFIR_TEST_E01") and os.environ.get("ANTHROPIC_API_KEY")),
                    reason="needs DFIR_TEST_E01 and ANTHROPIC_API_KEY")
def test_real_e2e(tmp_path):
    repo_config = Path(__file__).resolve().parents[1] / "config"
    res = CliRunner().invoke(app, ["run", "--case", "real", "--cases-dir", str(tmp_path / "cases"),
                                   "--config", str(repo_config), os.environ["DFIR_TEST_E01"]])
    assert res.exit_code == 0, res.output
    case_dir = tmp_path / "cases" / "real"
    assert (case_dir / "07_reports" / "final" / "report.md").exists()
    findings = json.loads((case_dir / "07_reports" / "final" / "findings.json").read_text(encoding="utf-8"))
    assert len(findings) >= 1 and all(f["event_ids"] for f in findings)


def test_default_relative_cases_dir_gives_absolute_step_paths(env, monkeypatch):
    # Regression (C1): the default --cases-dir is relative; tools (hayabusa) run with
    # another cwd, so every path handed to a step must be absolute.
    tmp_path, ev, brief, cfg = env
    monkeypatch.setattr(runner, "load_playbook",
                        lambda name: Playbook(name, [PlaybookStep("ctx", "ctx_parser")]))
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/rel", str(ev))
    assert res.exit_code == 0, res.output
    arts = json.loads((tmp_path / "cases" / "rel" / "_system" / "state" / "artifacts.json").read_text(encoding="utf-8"))
    a = arts["E001"]["ctx"]
    assert Path(a["work_dir"]).is_absolute() and Path(a["case_dir"]).is_absolute()


def test_changed_evidence_is_rehashed_and_reparsed(env, monkeypatch):
    # Regression (I1): a modified evidence file kept its old hashes and steps were skipped.
    import hashlib
    tmp_path, ev, brief, cfg = env
    monkeypatch.setattr(runner, "load_playbook",
                        lambda name: Playbook(name, [PlaybookStep("hash", "hash"),
                                                     PlaybookStep("ok", "ok_parser")]))
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    case_dir = tmp_path / "cases" / "t 1"
    st = ev.stat().st_mtime_ns
    ev.write_bytes(b"\x00" * 510 + b"\x55\xaa" + b"\x01" * 1024)
    os.utime(ev, ns=(st + 10**9, st + 10**9))
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    m = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))
    assert m["items"][0]["sha256"] == hashlib.sha256(ev.read_bytes()).hexdigest()
    recs = [json.loads(l) for l in (case_dir / "01_evidence" / "custody.log").read_text(encoding="utf-8").splitlines()]
    assert [r["args"] for r in recs if r["action"] == "evidence_changed"] == [["E001", ev.name]]
    parses = [r for r in recs if r["action"] == "parse"]
    assert len(parses) == 4  # both steps ran again on the second run
    con = __import__("duckdb").connect(str(case_dir / "_system" / "case.duckdb"))
    try:
        assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 3
        # I3: the finding verified on run 1 cited ids that were reloaded -> rejected, report still written
        assert {r[0] for r in con.execute("SELECT status FROM findings").fetchall()} == {"rejected"}
    finally:
        con.close()


def _findings(case_dir):
    import duckdb
    con = duckdb.connect(str(case_dir / "_system" / "case.duckdb"))
    try:
        return con.execute("SELECT title, status, round FROM findings ORDER BY id").fetchall()
    finally:
        con.close()


def test_rerun_without_new_data_skips_lead(env, monkeypatch):
    # Regression (I2): every rerun ran the lead again and duplicated its findings.
    tmp_path, ev, brief, cfg = env
    calls = []
    _router(monkeypatch, {"fake": lambda c: calls.append(1) or _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert len(calls) == 1
    assert "lead skipped: no new data since last run" in res.stderr
    md = _report(tmp_path)
    assert md.count("### 1. Suspicious test event") == 1 and "Exec summary" in md  # no duplicated finding; summary bullet is separate
    assert [(t, s) for t, s, _ in _findings(tmp_path / "cases" / "t 1")] == [
        ("Suspicious test event", "verified")]


def test_rerun_with_new_data_runs_next_round(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    seen = []

    def model(c):
        m = _good_model()
        seen.append(m)
        return m
    _router(monkeypatch, {"fake": model})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    ev2 = ev.parent / "disk2.dd"
    ev2.write_bytes(ev.read_bytes())
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev.parent))
    assert res.exit_code == 0, res.output
    assert len(seen) == 2
    assert [r for _, _, r in _findings(tmp_path / "cases" / "t 1")] == [1, 2]
    first_msg = seen[1].calls[0]["user_text"]
    assert "## Existing findings" in first_msg and "Suspicious test event" in first_msg.split(
        "## Existing findings", 1)[1]


def test_rerun_after_failed_lead_runs_lead_again(env, monkeypatch):
    tmp_path, ev, brief, cfg = env

    def boom(c):
        raise ModelError("provider down")
    _router(monkeypatch, {"fake": boom, "fake2": boom})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    calls = []
    _router(monkeypatch, {"fake": lambda c: calls.append(1) or _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    assert calls == [1]


def test_default_config_is_repo_config_not_cwd(env, monkeypatch, tmp_path_factory):
    # Regression (I7): `dfir run` defaulted --config to cwd-relative `config`.
    tmp_path, ev, brief, cfg = env
    from dfir import doctor
    monkeypatch.setattr(doctor, "DEFAULT_CONFIG", cfg)
    elsewhere = tmp_path_factory.mktemp("elsewhere")
    monkeypatch.chdir(elsewhere)  # no ./config here
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = CliRunner().invoke(app, ["run", "--case-dir", "cases/c", str(ev)])
    assert res.exit_code == 0, res.output
    assert (elsewhere / "cases" / "c" / "07_reports" / "final" / "report.md").exists()


def test_default_config_dir_resolution(tmp_path, monkeypatch):
    from dfir import doctor
    assert doctor.default_config_dir() == doctor.DEFAULT_CONFIG  # repo config exists
    monkeypatch.setattr(doctor, "DEFAULT_CONFIG", tmp_path / "missing")
    monkeypatch.chdir(tmp_path)
    assert doctor.default_config_dir() == tmp_path / "config"


NO_FOLDER_MSG = "error: no case folder given \u2014 pass --case-dir"


def test_no_location_non_tty_exit_2(env):
    tmp_path, ev, brief, cfg = env
    res = _run(cfg, str(ev))
    assert res.exit_code == 2
    assert NO_FOLDER_MSG in res.stderr
    assert not (tmp_path / "cases").exists()


def test_case_dir_option_creates_layout2_and_case_json(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    target = tmp_path / "my case"
    res = _run(cfg, "--case-dir", str(target), "--investigator", "J. Doe", str(ev))
    assert res.exit_code == 0, res.output
    assert (target / "00_brief").is_dir() and (target / "_system" / "case.duckdb").is_file()
    meta = json.loads((target / "case.json").read_text(encoding="utf-8"))
    assert meta["layout"] == 2 and meta["case"] == "my case" and meta["investigator"] == "J. Doe"
    assert meta["evidence_inputs"] == [str(ev.resolve())]
    assert meta["created_utc"] and meta["tool_version"]
    from dfir.activity_export import read_activity
    outs = [o["path"] for r in read_activity(target) if r.get("action") == "case_opened"
            for o in r.get("outputs", [])]
    assert any(p.endswith("case.json") for p in outs)
    # resume merges evidence inputs
    ev2 = ev.parent / "other.txt"
    ev2.write_text("x\n", encoding="utf-8")
    assert _run(cfg, "--case-dir", str(target), str(ev2)).exit_code == 0
    meta2 = json.loads((target / "case.json").read_text(encoding="utf-8"))
    assert meta2["evidence_inputs"] == [str(ev.resolve()), str(ev2.resolve())]
    assert meta2["created_utc"] == meta["created_utc"] and meta2["investigator"] == "J. Doe"


def test_case_plus_cases_dir_still_works(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case", "c9", "--cases-dir", str(tmp_path / "root"), str(ev))
    assert res.exit_code == 0, res.output
    assert json.loads((tmp_path / "root" / "c9" / "case.json").read_text(encoding="utf-8"))["case"] == "c9"


def test_interactive_prompts_used(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    target = tmp_path / "asked"
    res = CliRunner().invoke(app, ["run", "--config", str(cfg), str(ev)],
                             input=f"c1\n{target}\nAnn\n")
    assert res.exit_code == 0, res.output
    meta = json.loads((target / "case.json").read_text(encoding="utf-8"))
    assert meta["case"] == "c1" and meta["investigator"] == "Ann"


def test_case_dir_inside_evidence_exit_2(env):
    tmp_path, ev, brief, cfg = env
    target = ev.parent / "case"
    res = _run(cfg, "--case-dir", str(target), str(ev.parent))
    assert res.exit_code == 2
    assert "evidence" in res.stderr
    assert not target.exists()


def test_layout1_case_exit_2(env):
    tmp_path, ev, brief, cfg = env
    old = tmp_path / "old"
    old.mkdir()
    (old / "manifest.json").write_text("{}", encoding="utf-8")
    res = _run(cfg, "--case-dir", str(old), str(ev))
    assert res.exit_code == 2
    assert "layout-1" in res.output
    assert not (old / "00_brief").exists()


def test_corrupt_case_json_exit_2(env):
    tmp_path, ev, brief, cfg = env
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "case.json").write_text("{not json", encoding="utf-8")
    res = _run(cfg, "--case-dir", str(bad), str(ev))
    assert res.exit_code == 2


def test_layout1_case_json_reaches_layout_error_exit_2(env):
    tmp_path, ev, brief, cfg = env
    old = tmp_path / "old1"
    old.mkdir()
    (old / "case.json").write_text('{"layout": 1}', encoding="utf-8")
    res = _run(cfg, "--case-dir", str(old), str(ev))
    assert res.exit_code == 2
    assert "layout" in res.stderr
    assert not (old / "00_brief").exists()


def test_non_interactive_inside_repo_is_error(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(cli, "repo_root", lambda: repo)
    res = _run(cfg, "--case-dir", str(repo / "c"), str(ev))
    assert res.exit_code == 2
    assert "repository" in res.stderr
    assert not (repo / "c").exists()


def test_interactive_declined_warning_exit_2(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(cli, "repo_root", lambda: repo)
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    res = CliRunner().invoke(app, ["run", "--config", str(cfg), str(ev)],
                             input=f"c1\n{repo / 'c1'}\n\nn\nn\n")  # a long tmp path adds a 2nd warning
    assert res.exit_code == 2, res.output
    assert not (repo / "c1").exists()


def test_non_interactive_space_warning_continues(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    import shutil
    from collections import namedtuple
    U = namedtuple("U", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda p: U(0, 0, 5 << 30))
    monkeypatch.setattr(cli, "_evidence_bytes", lambda paths: 10 << 30)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", str(tmp_path / "lowspace"), str(ev))
    assert res.exit_code == 0, res.output
    assert "warning:" in res.stderr and "free space" in res.stderr


def test_register_and_labels_after_run(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    target = tmp_path / "reg case"
    res = _run(cfg, "--case-dir", str(target), str(ev))
    assert res.exit_code == 0, res.output
    man = json.loads((target / "_system" / "manifest.json").read_text(encoding="utf-8"))
    item = man["items"][0]
    assert item["label"] == "E001_WS01" and item["host"] == "WS01" and item["os"] == "windows"
    import csv
    reg = target / "01_evidence" / "evidence_register.csv"
    rows = list(csv.DictReader(reg.read_text(encoding="utf-8-sig").splitlines()))
    assert rows[0]["label"] == "E001_WS01"
    assert not list((target / "01_evidence").glob("*.tmp"))
    from dfir.activity_export import read_activity
    acts = read_activity(target)
    assert any(r.get("action") == "probe" and r["details"]["host"] == "WS01" for r in acts)
    assert any(r.get("action") == "evidence_register" for r in acts)


def test_rerun_does_not_reprobe_and_keeps_labels(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    calls = []

    def fake_probe(item, timeout_s):
        calls.append(item.evidence_id)
        return ProbeResult(None, "windows", [], None)  # success, no hostname

    monkeypatch.setattr(cli, "probe_disk", fake_probe)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    target = tmp_path / "rr case"
    assert _run(cfg, "--case-dir", str(target), str(ev)).exit_code == 0
    man1 = json.loads((target / "_system" / "manifest.json").read_text(encoding="utf-8"))
    assert calls == ["E001"] and man1["items"][0]["label"] == "E001_disk"
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", str(target), str(ev)).exit_code == 0
    man2 = json.loads((target / "_system" / "manifest.json").read_text(encoding="utf-8"))
    assert calls == ["E001"] and man2["items"][0]["label"] == "E001_disk"


def test_register_failure_is_a_limitation(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})

    def boom(case, manifest):
        raise PermissionError("locked")

    monkeypatch.setattr(cli, "write_register", boom)
    target = tmp_path / "lim case"
    res = _run(cfg, "--case-dir", str(target), str(ev))
    assert res.exit_code == 0, res.output
    report = next((target / "07_reports" / "final").glob("report.md")).read_text(encoding="utf-8")
    assert "evidence register not written: PermissionError" in report


def test_layout2_full_run(env, monkeypatch):
    from dfir.cli import read_activity
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", "--brief", str(brief), str(ev))
    assert res.exit_code == 0, res.output
    case_dir = tmp_path / "cases" / "t 1"
    for d in ("00_brief", "01_evidence", "02_extracted", "03_parsed", "04_detections", "05_timeline",
              "06_analysis", "07_reports", "logs", "_system"):
        assert (case_dir / d).is_dir(), d
    for f in ("07_reports/final/report.md", "01_evidence/evidence_register.csv", "03_parsed/_index.csv",
              "05_timeline/super-timeline.csv", "CASE_README.md", "logs/activity.jsonl"):
        assert (case_dir / f).is_file(), f
    readme = (case_dir / "CASE_README.md").read_text(encoding="utf-8")
    assert all(f"| {p} | done |" in readme for p in
               ("identification", "preservation", "examination", "analysis", "reporting"))
    recs = list(read_activity(case_dir))
    assert not [r for r in recs if r["action"] == "inventory"], "undeclared files"
    declared = [o for r in recs for o in (r["outputs"] or []) if o["file"] == "CASE_README.md"]
    assert declared and all(o.get("point_in_time") for o in declared)


def test_readme_shows_interrupted_phase_not_running(env, monkeypatch):
    tmp_path, ev, brief, cfg = env

    def ctrl_c(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "run_lead", ctrl_c)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code != 0
    readme = (tmp_path / "cases" / "t 1" / "CASE_README.md").read_text(encoding="utf-8")
    assert "| analysis | interrupted |" in readme
    assert "| reporting | not started |" in readme
    assert "running" not in readme.split("## Evidence")[0]


def test_readme_shows_failed_phase_after_stage_failure(env, monkeypatch):
    tmp_path, ev, brief, cfg = env

    def explode(*a, **k):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(cli, "run_pipeline", explode)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    readme = (tmp_path / "cases" / "t 1" / "CASE_README.md").read_text(encoding="utf-8")
    assert "| examination | failed |" in readme


def test_locked_extracted_dir_does_not_abort_intake_or_keep_stale_results(env, monkeypatch):
    # C1: a changed file whose extracted folder cannot be deleted must still be re-parsed.
    tmp_path, ev, brief, cfg = env
    monkeypatch.setattr(runner, "load_playbook",
                        lambda name: Playbook(name, [PlaybookStep("hash", "hash"),
                                                     PlaybookStep("ok", "ok_parser")]))
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    case_dir = tmp_path / "cases" / "t 1"
    label = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))["items"][0]["label"]
    (case_dir / "02_extracted" / label).mkdir(parents=True, exist_ok=True)
    (case_dir / "02_extracted" / label / "x.bin").write_bytes(b"1")
    st = ev.stat().st_mtime_ns
    ev.write_bytes(b"\x00" * 510 + b"\x55\xaa" + b"\x01" * 1024)
    os.utime(ev, ns=(st + 10**9, st + 10**9))

    def locked(path):
        raise PermissionError("locked")
    monkeypatch.setattr(runner, "_rmtree_force", locked)
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    recs = [json.loads(l) for l in (case_dir / "01_evidence" / "custody.log").read_text(encoding="utf-8").splitlines()]
    assert len([r for r in recs if r["action"] == "parse"]) == 4  # steps reran, no stale reuse
    assert "stage intake failed" not in res.output
    m = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))
    assert m["items"]
    assert "could not be removed" in (case_dir / "07_reports" / "final" / "report.md").read_text(encoding="utf-8")


def test_case_json_exists_even_if_brief_copy_fails(env, monkeypatch):
    # I3: the folder must stay resumable when the case stage dies early.
    from dfir.case import Case
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})

    def boom(self, text):
        raise OSError("disk full")
    monkeypatch.setattr(Case, "set_brief", boom)
    _run(cfg, "--case-dir", "cases/t 1", "--brief", str(brief), str(ev))
    assert (tmp_path / "cases" / "t 1" / "case.json").is_file()
    monkeypatch.undo()
    # (resume check) a plain re-run is accepted, not refused as foreign
    from dfir.case_folder import check_case_folder
    assert check_case_folder(tmp_path / "cases" / "t 1", [ev], None, 0).resume


def test_case_at_oserror_is_clean_exit_2(env, monkeypatch):
    # M8
    from dfir.case import Case
    tmp_path, ev, brief, cfg = env

    def deny(path):
        raise PermissionError("denied")
    monkeypatch.setattr(Case, "at", classmethod(lambda cls, path: deny(path)))
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 2, res.output
    assert "cannot create the case folder" in res.output


def test_stale_exports_removed_and_logged(env, monkeypatch):
    # I2: leftovers from an earlier run must not look current.
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    case_dir = tmp_path / "cases" / "t 1"
    stale = case_dir / "04_detections" / "OLD" / "hayabusa.csv"
    stale.parent.mkdir(parents=True)
    stale.write_text("x", encoding="utf-8")
    stale2 = case_dir / "05_timeline" / "by-host" / "vanished.csv"
    stale2.parent.mkdir(parents=True, exist_ok=True)
    stale2.write_text("x", encoding="utf-8")
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    assert not stale.exists() and not stale2.exists()
    assert (case_dir / "03_parsed" / "_index.csv").is_file()
    recs = [json.loads(l) for l in (case_dir / "logs" / "activity.jsonl").read_text(encoding="utf-8").splitlines()]
    rm = [r for r in recs if r.get("action") == "stale_removed" and r.get("details", {}).get("removed")]
    assert rm and any("vanished.csv" in p for p in rm[-1]["details"]["removed"])
