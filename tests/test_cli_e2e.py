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
        "dissect_plugin_groups: {}\nstep_timeout_s: 60\nagent_max_steps: 10\n", encoding="utf-8")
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
                        lambda name, **kw: Playbook(name, [PlaybookStep("ok", "ok_parser")]))
    monkeypatch.setattr(cli, "fix_missing", lambda settings, deps=None: list(ALL_OK))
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
    monkeypatch.setattr(cli, "fix_missing", lambda s, deps=None: ALL_OK + [ToolCheck("hayabusa", False, "not found")])
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert "missing dependency hayabusa: not found" in _report(tmp_path).split("## Limitations", 1)[1]


def test_run_skips_registry_tools_in_deps_and_names_fallbacks(env, monkeypatch):
    """Registry tools and .NET are not run dependencies: no `[deps] tool:X: FAIL` line and no
    limitation; one advisory line names the pipeline tools that fall back to Dissect."""
    tmp_path, ev, brief, cfg = env
    from dfir import deps
    seen = {}

    def fake_fix(settings, dependencies=None):
        seen["names"] = [d.name for d in dependencies]
        return ALL_OK + [ToolCheck("tool:PECmd", False, "not_installed: x"), ToolCheck("dotnet", False, "y")]
    monkeypatch.setattr(cli, "fix_missing", fake_fix)
    monkeypatch.setattr(deps, "missing_pipeline_tools", lambda s: ["PECmd", "WxTCmd"])
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert seen["names"] and not any(n.startswith("tool:") or n == "dotnet" for n in seen["names"])
    assert "yara-python" in seen["names"] and "hayabusa" in seen["names"]
    assert "tool:PECmd" not in res.stderr and "FAIL" not in res.stderr
    advisory = [ln for ln in res.stderr.splitlines() if "falling back to Dissect" in ln]
    assert len(advisory) == 1 and "PECmd, WxTCmd" in advisory[0]
    lims = _report(tmp_path).split("## Limitations", 1)[1]
    assert "PECmd" not in lims and "dotnet" not in lims


def test_missing_pipeline_tools_lists_ez_steps_and_pipeline_entries(tmp_path, monkeypatch):
    from dfir import deps
    from dfir.settings import Settings
    from dfir.toolreg import status
    status.clear_caches()
    s = Settings(workers=1, tools={}, tools_dir=tmp_path / "empty tools root")
    names = deps.missing_pipeline_tools(s)
    assert "PECmd" in names and "EvtxECmd" in names           # EZ parser steps
    assert "TimelineExplorer" not in names and "capa" not in names  # GUI / agent-only tools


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
    txt = tmp_path / "evidence dir" / "blob.dat"
    txt.write_bytes(bytes(range(1, 256)) * 4)  # unidentifiable binary: unsupported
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
    assert len(h) == 1 and h[0]["input_sha256"] == sha and h[0]["args"] == ["blob.dat"]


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
    monkeypatch.setattr(doctor, "fix_missing", lambda s, deps=None, allow_install=False: list(ALL_OK) if allow_install else pytest.fail("doctor --fix must allow install"))
    monkeypatch.setattr(doctor, "install_all", lambda s, **kw: [])  # registry tools: no downloads here
    from dfir.toolreg.install import InstallResult
    monkeypatch.setattr(doctor, "record_hayabusa",
                        lambda s: InstallResult("hayabusa", False, "skipped", "not installed"))
    res = CliRunner().invoke(app, ["doctor", "--config", str(cfg), "--fix"])
    assert res.exit_code == 0, res.output


_CRED_VARS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "DFIR_ALT_MODEL", "DFIR_ALT_BASE_URL",
              "DFIR_ALT_API_KEY")


def _anthropic_config(cfg: Path, team: bool = False) -> None:
    """models.yaml with the real provider names (default factories: credentials are checked)."""
    (cfg / "models.yaml").write_text(
        "roles:\n  lead:\n    - {provider: anthropic, model: m1}\n"
        '    - {provider: openai_compat, model: "${DFIR_ALT_MODEL}", base_url_env: DFIR_ALT_BASE_URL, '
        "api_key_env: DFIR_ALT_API_KEY}\n", encoding="utf-8")
    if team:
        s = cfg / "settings.yaml"
        s.write_text(s.read_text(encoding="utf-8") + "agent_mode: team\n", encoding="utf-8")


def _spy_factories(monkeypatch, factory):
    from dfir.llm import router as router_mod
    monkeypatch.setitem(router_mod.DEFAULT_FACTORIES, "anthropic", factory)
    monkeypatch.setitem(router_mod.DEFAULT_FACTORIES, "openai_compat", factory)


@pytest.mark.parametrize("team", [False, True])
def test_no_model_credentials_skips_ai_analysis_up_front(env, monkeypatch, team):
    tmp_path, ev, brief, cfg = env
    for v in _CRED_VARS:
        monkeypatch.delenv(v, raising=False)
    _anthropic_config(cfg, team)
    called = []
    _spy_factories(monkeypatch, lambda c: called.append(c) or pytest.fail("no model call without credentials"))
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert not called
    warn = [l for l in res.stderr.splitlines() if l.startswith("warning:") and "model credentials" in l]
    assert len(warn) == 1 and "ANTHROPIC_API_KEY" in warn[0]
    # the warning comes before intake starts
    assert res.stderr.index(warn[0]) < res.stderr.index("[intake] start")
    lims = _report(tmp_path).split("## Limitations", 1)[1]
    assert ("AI analysis skipped: no model credentials (set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN)"
            in lims)
    assert "Lead agent status" not in lims
    recs = [json.loads(l) for l in (tmp_path / "cases" / "t 1" / "logs" / "activity.jsonl")
            .read_text(encoding="utf-8").splitlines()]
    ev_ = [r for r in recs if r["kind"] == "model_credentials_missing"]
    assert len(ev_) == 1
    assert ev_[0]["phase"] == "analysis" and ev_[0]["status"] == "skipped"
    assert "ANTHROPIC_API_KEY" in ev_[0]["message"]
    seq_intake = min(r["seq"] for r in recs if r["phase"] == "identification")
    assert ev_[0]["seq"] < seq_intake


def _ask(monkeypatch, value, interactive=True):
    """Pretend stdin is a terminal and the hidden prompt returns value; returns the prompts asked."""
    from dfir import keys_cli
    from types import SimpleNamespace
    prompts = []
    monkeypatch.setattr(cli, "_interactive", lambda: interactive)
    monkeypatch.setattr(keys_cli, "read_secret", lambda p: prompts.append(p) or value)
    real_check = cli.check_case_folder

    def no_warnings(*a, **kw):  # a long temp path would otherwise ask "Continue?" interactively
        r = real_check(*a, **kw)
        return SimpleNamespace(errors=r.errors, warnings=[], in_repo=r.in_repo)
    monkeypatch.setattr(cli, "check_case_folder", no_warnings)
    for v in _CRED_VARS:
        monkeypatch.delenv(v, raising=False)
    return prompts


def test_run_asks_for_a_missing_key_and_saves_it(env, monkeypatch, memory_keyring):
    tmp_path, ev, brief, cfg = env
    key = "k" * 40
    prompts = _ask(monkeypatch, key)
    _anthropic_config(cfg)
    used = []
    _spy_factories(monkeypatch, lambda c: used.append(1) or _good_model())
    res = CliRunner().invoke(app, ["run", "--config", str(cfg), "--case-dir", "cases/t 1", str(ev)],
                             input="y\n")
    assert res.exit_code == 0, res.output
    assert len(prompts) == 1 and prompts[0].startswith("No API key found for Anthropic. Enter it now")
    assert "press Enter to skip" in prompts[0]
    assert "Save it securely in" in res.output and "[Y/n]" in res.output
    assert memory_keyring.store[("dfir-agent", "anthropic")] == key
    assert "no model credentials" not in res.stderr and used
    case = tmp_path / "cases" / "t 1"
    for p in case.rglob("*"):  # the key never reaches a case file
        if p.is_file():
            assert key.encode() not in p.read_bytes(), p


def test_run_key_for_this_run_only(env, monkeypatch, memory_keyring):
    tmp_path, ev, brief, cfg = env
    key = "q" * 40
    _ask(monkeypatch, key)
    _anthropic_config(cfg)
    used = []
    _spy_factories(monkeypatch, lambda c: used.append(1) or _good_model())
    res = CliRunner().invoke(app, ["run", "--config", str(cfg), "--case-dir", "cases/t 1", str(ev)],
                             input="n\n")
    assert res.exit_code == 0, res.output
    assert memory_keyring.store == {} and used
    assert "no model credentials" not in res.stderr
    for p in (tmp_path / "cases" / "t 1").rglob("*"):
        if p.is_file():
            assert key.encode() not in p.read_bytes(), p


def test_run_enter_skips_the_key(env, monkeypatch, memory_keyring):
    tmp_path, ev, brief, cfg = env
    prompts = _ask(monkeypatch, "")
    _anthropic_config(cfg)
    _spy_factories(monkeypatch, lambda c: pytest.fail("no model call without credentials"))
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert len(prompts) == 1 and memory_keyring.store == {}
    assert "no model credentials" in res.stderr


@pytest.mark.parametrize("interactive,flag", [(False, []), (True, ["--no-prompt"])])
def test_run_does_not_ask_without_a_terminal_or_with_no_prompt(env, monkeypatch, interactive, flag):
    tmp_path, ev, brief, cfg = env
    prompts = _ask(monkeypatch, "k" * 40, interactive=interactive)
    _anthropic_config(cfg)
    _spy_factories(monkeypatch, lambda c: pytest.fail("no model call without credentials"))
    res = _run(cfg, *flag, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert not prompts
    assert "no model credentials" in res.stderr


def test_run_does_not_ask_when_a_key_is_stored(env, monkeypatch):
    from dfir.llm import keystore
    tmp_path, ev, brief, cfg = env
    prompts = _ask(monkeypatch, "")
    keystore.set("anthropic", "k" * 40)
    _anthropic_config(cfg)
    _spy_factories(monkeypatch, lambda c: _good_model())
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert not prompts and "no model credentials" not in res.stderr


def test_rejected_credentials_are_said_plainly(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    for v in _CRED_VARS:
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "-".join(["fake"] * 4))
    _anthropic_config(cfg)

    def rejected(c):
        raise ModelError("anthropic APIStatusError 401: Error code: 401 - authentication_error")
    _spy_factories(monkeypatch, rejected)
    res = _run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert "no model credentials" not in res.stderr
    lims = _report(tmp_path).split("## Limitations", 1)[1]
    assert "AI analysis failed: the model provider rejected the credentials (401)" in lims
    assert "APIStatusError" not in lims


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
                        lambda name, **kw: Playbook(name, [PlaybookStep("ctx", "ctx_parser")]))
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
                        lambda name, **kw: Playbook(name, [PlaybookStep("hash", "hash"),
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


def test_failed_probe_is_retried_once_then_noted(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    calls = []

    def fake_probe(item, timeout_s):
        calls.append(item.evidence_id)
        return ProbeResult(None, None, [], "probe timed out after 120s")

    monkeypatch.setattr(cli, "probe_disk", fake_probe)
    target = tmp_path / "fp case"
    for _ in range(3):
        _router(monkeypatch, {"fake": lambda c: _good_model()})
        assert _run(cfg, "--case-dir", str(target), str(ev)).exit_code == 0
    assert calls == ["E001", "E001"]  # max 2 attempts, the third run does not probe
    it = json.loads((target / "_system" / "manifest.json").read_text(encoding="utf-8"))["items"][0]
    assert it["probe_attempts"] == 2 and it["probed"] is False
    assert any("probe failed 2 times" in n for n in it["notes"])


def _routing_events(target):
    recs = [json.loads(l) for l in (target / "logs" / "activity.jsonl").read_text(encoding="utf-8").splitlines()
            if l.strip()]
    return [r for r in recs if r.get("action") == "os_routing"]


def test_linux_image_is_routed_to_linux_disk(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    seen = []
    monkeypatch.setattr(runner, "load_playbook",
                        lambda name, **kw: seen.append(name) or Playbook(name, [PlaybookStep("ok", "ok_parser")]))
    monkeypatch.setattr(cli, "probe_disk",
                        lambda item, timeout_s: ProbeResult("web01", "linux", ["ExtFilesystem"], None))
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    target = tmp_path / "linux case"
    res = _run(cfg, "--case-dir", str(target), str(ev))
    assert res.exit_code == 0, res.output
    it = json.loads((target / "_system" / "manifest.json").read_text(encoding="utf-8"))["items"][0]
    assert it["status"] == "pending" and it["playbook"] == "linux_disk"
    assert not any("no playbook yet" in n for n in it["notes"])
    assert "linux_disk" in seen and "windows_disk" not in seen
    assert "[pipeline] E001 ok done" in res.stderr
    ev_ = _routing_events(target)
    assert len(ev_) == 1 and ev_[0]["message"] == "disk.dd: OS linux: routed to linux_disk"
    report = (target / "07_reports" / "final" / "report.md").read_text(encoding="utf-8")
    assert "no playbook yet" not in report


def test_other_unix_image_is_unsupported_with_note(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    monkeypatch.setattr(cli, "probe_disk",
                        lambda item, timeout_s: ProbeResult("mac01", "macos", ["ApfsFilesystem"], None))
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    target = tmp_path / "mac case"
    res = _run(cfg, "--case-dir", str(target), str(ev))
    assert res.exit_code == 0, res.output
    it = json.loads((target / "_system" / "manifest.json").read_text(encoding="utf-8"))["items"][0]
    assert it["status"] == "unsupported" and it["playbook"] is None
    assert it["notes"].count("OS macos: no playbook yet") == 1
    assert "[pipeline] E001" not in res.stderr
    ev_ = _routing_events(target)
    assert len(ev_) == 1 and ev_[0]["message"] == "disk.dd: OS macos: no playbook yet"
    report = (target / "07_reports" / "final" / "report.md").read_text(encoding="utf-8")
    assert "OS macos: no playbook yet" in report and "Linux playbook planned" not in report


def test_moved_image_keeps_id_and_is_not_parsed_again(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    target = tmp_path / "mv case"
    assert _run(cfg, "--case-dir", str(target), str(ev)).exit_code == 0
    new = tmp_path / "other drive" / ev.name
    new.parent.mkdir()
    ev.rename(new)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", str(target), str(new))
    assert res.exit_code == 0, res.output
    items = json.loads((target / "_system" / "manifest.json").read_text(encoding="utf-8"))["items"]
    assert [i["evidence_id"] for i in items] == ["E001"] and items[0]["moved_from"]
    assert "[pipeline] E001 ok done" in res.stderr  # reused step, same evidence id
    actions = [json.loads(l)["action"] for l in
               (target / "01_evidence" / "custody.log").read_text(encoding="utf-8").splitlines()]
    assert "evidence_moved" in actions and "evidence_changed" not in actions
    from dfir.activity_export import read_activity
    moved = [r for r in read_activity(target) if r.get("action") == "evidence_moved"]
    assert moved and all(r["kind"] == "custody_event" for r in moved)  # no outputs: not artifact_written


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
                        lambda name, **kw: Playbook(name, [PlaybookStep("hash", "hash"),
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


# ---- Plan E Task 5: log sources ------------------------------------------------------------

_FIXLOGS = Path(__file__).parent / "fixtures" / "logs"


def _zs_csv(day: int) -> str:
    lines = (_FIXLOGS / "zscaler_nss_web.csv").read_text(encoding="utf-8").splitlines()
    return "\n".join([lines[0]] + [ln.replace("Sep 18", f"Sep {day:02d}") for ln in lines[1:]]) + "\n"


def _events_by_eid(case_dir) -> dict:
    import duckdb
    con = duckdb.connect(str(case_dir / "_system" / "case.duckdb"))
    try:
        return dict(con.execute("SELECT evidence_id, count(*) FROM events GROUP BY 1").fetchall())
    finally:
        con.close()


def test_log_source_older_file_rerun_no_duplicate_rows(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    logs = tmp_path / "logs"
    (logs / "zscaler").mkdir(parents=True)
    for d in (17, 18):
        (logs / "zscaler" / f"web-{d}.csv").write_text(_zs_csv(d), encoding="utf-8")
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/ls", str(logs)).exit_code == 0
    case_dir = tmp_path / "cases" / "ls"
    man = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))
    (src,) = [i for i in man["items"] if i.get("source_key")]
    assert len(man["items"]) == 1 and src["label"] == "L001_zscaler-nss-web-csv"
    assert _events_by_eid(case_dir) == {src["evidence_id"]: 3}
    (logs / "zscaler" / "web-16.csv").write_text(_zs_csv(16), encoding="utf-8")  # older, arrives later
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/ls", str(logs))
    assert res.exit_code == 0, res.output
    man2 = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))
    (src2,) = [i for i in man2["items"] if i.get("source_key")]
    assert len(man2["items"]) == 1
    assert (src2["evidence_id"], src2["label"]) == (src["evidence_id"], src["label"])
    assert len(src2["members"]) == 3
    assert _events_by_eid(case_dir) == {src["evidence_id"]: 3}  # re-parsed once, no duplicates
    recs = [json.loads(l) for l in (case_dir / "01_evidence" / "custody.log").read_text(encoding="utf-8").splitlines()]
    assert [r["evidence_id"] for r in recs if r["action"] == "evidence_changed"] == [src["evidence_id"]]
    lst = case_dir / "01_evidence" / "log_sources" / f"{src['label']}_files.csv"
    assert lst.is_file()
    from dfir.activity_export import read_activity
    acts = list(read_activity(case_dir))
    assert not [r for r in acts if r["action"] == "inventory"], "undeclared files"
    ident = [r for r in acts if r.get("action") == "identify" and r.get("evidence_id") == src["evidence_id"]]
    assert ident and ident[-1]["details"]["log_type"] == "zscaler_nss_web_csv"
    assert ident[-1]["details"]["log_score"] >= 0.8 and "log_runner_up" in ident[-1]["details"]


def test_plan_d_log_items_merged_rows_deleted(env, monkeypatch):
    from dfir.case import Case
    from dfir.store.loader import load_rows
    from dfir.store.schema import open_store
    tmp_path, ev, brief, cfg = env
    logs = tmp_path / "logs"
    (logs / "zs").mkdir(parents=True)
    a, b = logs / "zs" / "a.csv", logs / "zs" / "b.csv"
    a.write_text(_zs_csv(17), encoding="utf-8")
    b.write_text(_zs_csv(18), encoding="utf-8")
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/pd", str(ev)).exit_code == 0  # disk only
    case_dir = tmp_path / "cases" / "pd"
    case = Case.at(case_dir)
    man = json.loads(case.manifest_path.read_text(encoding="utf-8"))
    for eid, p in (("E002", a), ("E003", b)):  # Plan D wrote one item per log file
        st = p.stat()
        man["items"].append({"evidence_id": eid, "path": str(p.resolve()), "segments": [],
                             "kind": "text_log", "encrypted": False, "size": st.st_size,
                             "mtime_ns": st.st_mtime_ns, "sha256": None, "md5": None,
                             "playbook": None, "status": "unsupported", "notes": [],
                             "label": f"L{eid[1:]}_{p.stem}"})
    case.manifest_path.write_text(json.dumps(man), encoding="utf-8")
    rows = tmp_path / "rows.jsonl"
    rows.write_text(json.dumps({"kind": "event", "ts_utc": "2020-01-01T00:00:00Z", "artifact": "x",
                                "message": "old per-file row"}) + "\n", encoding="utf-8")
    con = open_store(case.db_path)
    try:
        load_rows(con, rows, "E002", "plan_d")
    finally:
        con.close()
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/pd", str(ev), str(logs))
    assert res.exit_code == 0, res.output
    man2 = json.loads(case.manifest_path.read_text(encoding="utf-8"))
    by = {i["evidence_id"]: i for i in man2["items"]}
    assert sorted(by) == ["E001", "E002", "E003", "E004"]
    assert by["E002"]["status"] == "merged" and by["E003"]["status"] == "merged"
    assert f"merged into {by['E004']['label']}" in by["E002"]["notes"]
    counts = _events_by_eid(case_dir)
    assert "E002" not in counts and counts.get("E004") == 3


def test_log_hint_flags_validated(env):
    tmp_path, ev, brief, cfg = env
    for args in (["--log-hint", "nokey"], ["--log-hint", "zs=not_a_profile"],
                 ["--log-tz", "zs=Mars/Base"], ["--log-year", "zs=soon"], ["--log-year", "zs=1800"]):
        res = _run(cfg, "--case-dir", "cases/h", *args, str(ev))
        assert res.exit_code == 2, (args, res.output)


def test_log_hint_flags_applied(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    logs = tmp_path / "logs"
    (logs / "Web").mkdir(parents=True)
    (logs / "Web" / "a.log").write_text("".join(f"hello {i}\n" for i in range(5)), encoding="utf-8")
    (cfg / "log_hints.yaml").write_text("timezones:\n  web: '+05:30'\nyears:\n  web: 2019\n",
                                        encoding="utf-8")
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/hh", "--log-hint", "logs\\WEB=syslog_rfc3164",
               "--log-tz", "web/a=+02:00", str(logs))
    assert res.exit_code == 0, res.output
    man = json.loads((tmp_path / "cases" / "hh" / "_system" / "manifest.json").read_text(encoding="utf-8"))
    (src,) = [i for i in man["items"] if i.get("source_key")]
    assert src["log_type"] == "syslog_rfc3164" and src["log_status"] == "identified"
    assert src["log_tz"] == "+02:00" and src["log_year"] == 2019  # flag beats the file; longest wins


def test_hint_flags_persist_across_runs(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    logs = tmp_path / "logs"
    (logs / "zs").mkdir(parents=True)
    (logs / "zs" / "web.csv").write_text(_zs_csv(17), encoding="utf-8")
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/hp", "--log-tz", "zs=+02:00", str(logs)).exit_code == 0
    case_dir = tmp_path / "cases" / "hp"
    meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    assert meta["log_hints"]["timezones"] == {"zs": "+02:00"}
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/hp", str(logs))  # flag omitted on the resume run
    assert res.exit_code == 0, res.output
    man = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))
    (src,) = [i for i in man["items"] if i.get("source_key")]
    assert src["log_tz"] == "+02:00"
    recs = [json.loads(l) for l in (case_dir / "01_evidence" / "custody.log").read_text(encoding="utf-8").splitlines()]
    assert not [r for r in recs if r["action"] == "evidence_changed"]  # no re-parse
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/hp", "--log-tz", "zs=+03:00", str(logs)).exit_code == 0
    man = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))
    (src,) = [i for i in man["items"] if i.get("source_key")]
    assert src["log_tz"] == "+03:00"  # an explicit new value wins and re-parses


# ---- Plan E Task 7: questions and dfir answer ---------------------------------------------------

_APACHE = '203.0.113.9 - - [18/Sep/2020:04:17:0{n} +0000] "GET /a{n} HTTP/1.1" 200 5 "-" "ua"\n'


def _odd_log(logs: Path) -> Path:
    """10 lines of which 3 are apache combined: unknown to the scorer (< 0.5), parsed generically."""
    p = logs / "web" / "odd.log"
    p.parent.mkdir(parents=True, exist_ok=True)
    junk = "junk line {n}\n"
    lines = [_APACHE.format(n=0), junk.format(n=0), _APACHE.format(n=1), junk.format(n=1),
             junk.format(n=2), _APACHE.format(n=2)] + [junk.format(n=n) for n in range(3, 7)]
    p.write_text("".join(lines), encoding="utf-8")
    return p


def _real_log_playbooks(monkeypatch):
    """The env fixture swaps every playbook for the fake ok_parser; log sources need the real ones."""
    from dfir.pipeline.playbooks import load_playbook as real
    fake = runner.load_playbook
    monkeypatch.setattr(runner, "load_playbook",
                        lambda name, **kw: (real(name, **kw) if name in ("log_source", "evtx_logs")
                                            else fake(name, **kw)))


def _answer(cfg, case_dir, *args):
    return CliRunner().invoke(app, ["answer", "--config", str(cfg), "--case-dir", str(case_dir), *args])


def _state(case_dir):
    return json.loads((case_dir / "_system" / "state" / "questions.json").read_text(encoding="utf-8"))["questions"]


def _qid_of(case_dir, kind):
    return next(q["id"] for q in _state(case_dir) if q["kind"] == kind)


def _manifest_src(case_dir):
    man = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))
    return [i for i in man["items"] if i.get("source_key")]


def _changed_ids(case_dir):
    recs = [json.loads(l) for l in (case_dir / "01_evidence" / "custody.log").read_text(encoding="utf-8").splitlines()]
    return [r["evidence_id"] for r in recs if r["action"] == "evidence_changed"]


def test_answer_profile_reparsed_once_and_persists_three_runs(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _real_log_playbooks(monkeypatch)
    logs = tmp_path / "logs"
    _odd_log(logs)
    case_dir = tmp_path / "cases" / "qa"
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/qa", str(logs))
    assert res.exit_code == 0, res.output
    (src,) = _manifest_src(case_dir)
    assert src["log_status"] == "unknown" and src["log_type"] == "generic_text"
    label, eid = src["label"], src["evidence_id"]
    assert _events_by_eid(case_dir) == {eid: 10}
    assert "[questions]" in res.stderr and (case_dir / "QUESTIONS.md").is_file()
    assert "QUESTIONS.md" in (case_dir / "CASE_README.md").read_text(encoding="utf-8")
    qid = _qid_of(case_dir, "log_type")
    ans = _answer(cfg, case_dir, qid, "apache_combined")
    assert ans.exit_code == 0, ans.output
    q = next(x for x in _state(case_dir) if x["id"] == qid)
    assert q["status"] == "answered" and q["answer"] == "apache_combined" and q["applied"] is False
    counts = []
    for _ in range(2):  # runs 2 and 3
        _router(monkeypatch, {"fake": lambda c: _good_model()})
        res = _run(cfg, "--case-dir", "cases/qa", str(logs))
        assert res.exit_code == 0, res.output
        counts.append(_events_by_eid(case_dir))
        (s,) = _manifest_src(case_dir)
        assert s["label"] == label and s["log_type"] == "apache_combined" and s["log_status"] == "identified"
        assert s["answered"]["log_type"] == "apache_combined"
    assert counts == [{eid: 3}, {eid: 3}]  # re-parsed once, stable afterwards
    assert _changed_ids(case_dir).count(eid) == 1
    assert next(x for x in _state(case_dir) if x["id"] == qid)["applied"] is True
    from dfir.activity_export import read_activity
    acts = list(read_activity(case_dir))
    assert [r for r in acts if r["action"] == "answer" and r["actor"] == "analyst"]
    assert not [r for r in acts if r["action"] == "inventory"], "undeclared files"


def _custom_profiles(tmp_path, cfg):
    d = tmp_path / "elsewhere" / "my_profiles"
    d.mkdir(parents=True)
    (d / "acme_audit.yaml").write_text(
        "name: acme_audit\ntitle: Acme audit\nfamily: acme\ncategory: other\nformat: jsonl\n"
        "required_keys: [acme_evt, acme_who]\nfields:\n  user: acme_who\n  action: acme_evt\n"
        "  message: acme_evt\n", encoding="utf-8")
    with open(cfg / "settings.yaml", "a", encoding="utf-8") as fh:
        fh.write(f"log_profiles_dir: '{d.as_posix()}'\n")


def test_custom_log_profiles_dir_honoured_everywhere(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _real_log_playbooks(monkeypatch)
    _custom_profiles(tmp_path, cfg)
    logs = tmp_path / "logs" / "acme"
    logs.mkdir(parents=True)
    (logs / "audit.jsonl").write_text(
        "".join(f'{{"acme_evt": "login{i}", "acme_who": "u{i}"}}\n' for i in range(5)), encoding="utf-8")
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/cp", "--log-hint", "acme=acme_audit", str(tmp_path / "logs"))
    assert res.exit_code == 0, res.output  # the flag validates against the custom dir too
    case_dir = tmp_path / "cases" / "cp"
    (src,) = _manifest_src(case_dir)
    assert src["log_type"] == "acme_audit" and src["log_status"] == "identified"
    assert list(_events_by_eid(case_dir).values()) == [5]  # identified at intake AND parsed
    # no hint: identification alone finds it
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/cp2", str(tmp_path / "logs")).exit_code == 0
    (src2,) = _manifest_src(tmp_path / "cases" / "cp2")
    assert src2["log_type"] == "acme_audit"


def test_answer_validates_against_custom_profiles_dir(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _real_log_playbooks(monkeypatch)
    logs = tmp_path / "logs"
    _odd_log(logs)
    case_dir = tmp_path / "cases" / "ca"
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/ca", str(logs)).exit_code == 0
    _custom_profiles(tmp_path, cfg)  # defined after the run: only answer's --config can see it
    qid = _qid_of(case_dir, "log_type")
    res = _answer(cfg, case_dir, qid, "ACME_Audit")
    assert res.exit_code == 0, res.output
    assert next(x for x in _state(case_dir) if x["id"] == qid)["answer"] == "acme_audit"  # canonicalised


def test_answer_writes_no_custody_line(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _real_log_playbooks(monkeypatch)
    logs = tmp_path / "logs"
    _odd_log(logs)
    case_dir = tmp_path / "cases" / "nc"
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/nc", str(logs)).exit_code == 0
    custody = case_dir / "01_evidence" / "custody.log"
    before = custody.read_bytes()
    assert _answer(cfg, case_dir, _qid_of(case_dir, "log_type"), "apache_combined").exit_code == 0
    assert custody.read_bytes() == before  # the applying run records answer_applied; answer never writes


def test_answer_tz_alias(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _real_log_playbooks(monkeypatch)
    logs = tmp_path / "logs"
    (logs / "zs").mkdir(parents=True)
    (logs / "zs" / "web.csv").write_text(_zs_csv(17), encoding="utf-8")
    case_dir = tmp_path / "cases" / "tz"
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/tz", str(logs)).exit_code == 0
    qid = _qid_of(case_dir, "timezone")
    assert _answer(cfg, case_dir, "--tz", qid, "-05:00").exit_code == 0  # a leading '-' is a value
    assert next(x for x in _state(case_dir) if x["id"] == qid)["answer"] == "-05:00"
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/tz", str(logs)).exit_code == 0
    (s,) = _manifest_src(case_dir)
    assert s["log_tz"] == "-05:00"
    import duckdb
    con = duckdb.connect(str(case_dir / "_system" / "case.duckdb"))
    try:
        assert con.execute("SELECT DISTINCT ts_source_tz FROM events").fetchall() == [("-05:00",)]
    finally:
        con.close()
    assert not (case_dir / "QUESTIONS.md").exists()  # nothing open any more


def test_bad_values_exit_2(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    logs = tmp_path / "logs"
    (logs / "zs").mkdir(parents=True)
    (logs / "zs" / "web.csv").write_text(_zs_csv(17), encoding="utf-8")
    case_dir = tmp_path / "cases" / "bv"
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/bv", str(logs)).exit_code == 0
    qid = _qid_of(case_dir, "timezone")
    for args in ((qid, "Mars/Base"), (qid, "25:99"), (qid, ""), ("--tz", "Q99", "UTC")):
        assert _answer(cfg, case_dir, *args).exit_code == 2, args
    assert next(x for x in _state(case_dir) if x["id"] == qid)["status"] == "open"  # nothing recorded
    assert _answer(cfg, case_dir, qid, "UTC").exit_code == 0


def test_unknown_id_and_bad_folder_exit_2(env, tmp_path):
    tmp_path, ev, brief, cfg = env
    case_dir = tmp_path / "cases" / "ui"
    from dfir.case import Case
    Case.at(case_dir)
    (case_dir / "case.json").write_text(json.dumps({"layout": 2}), encoding="utf-8")
    assert _answer(cfg, case_dir, "Q7", "x").exit_code == 2
    assert _answer(cfg, tmp_path / "nowhere", "Q1", "x").exit_code == 2
    assert not (tmp_path / "nowhere").exists()  # a bad folder is not created


def _zipcrypto_zip(path: Path, name: str, data: bytes, password: str) -> None:
    """A real traditional-encryption (ZipCrypto) zip, stored: the stdlib can only read those."""
    import struct
    import zlib
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)

    def upd(k, b):
        k0 = table[(k[0] ^ b) & 0xFF] ^ (k[0] >> 8)
        k1 = ((k[1] + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = table[(k[2] ^ (k1 >> 24)) & 0xFF] ^ (k[2] >> 8)
        return [k0, k1, k2]

    keys = [305419896, 591751049, 878082192]
    for b in password.encode():
        keys = upd(keys, b)
    crc = zlib.crc32(data) & 0xFFFFFFFF
    out = bytearray()
    for p in bytes(range(11)) + bytes([crc >> 24]) + data:
        t = (keys[2] | 2) & 0xFFFF
        out.append(p ^ (((t * (t ^ 1)) >> 8) & 0xFF))
        keys = upd(keys, p)
    nm = name.encode()
    local = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 1, 0, 0, 0x21, crc, len(out), len(data),
                        len(nm), 0) + nm + bytes(out)
    central = struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 1, 0, 0, 0x21, crc, len(out),
                          len(data), len(nm), 0, 0, 0, 0, 0, 0) + nm
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(central), len(local), 0)
    path.write_bytes(local + central + eocd)


def test_password_never_written_to_logs(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    pw = "Tr0ub4dor&3-xyz"
    pkg = tmp_path / "pkg" / "triage.zip"
    pkg.parent.mkdir()
    _zipcrypto_zip(pkg, "var/log/auth.log",
                   b"2026-01-02 03:04:05 host sshd[1]: Accepted password for bob\n" * 5, pw)
    case_dir = tmp_path / "cases" / "pw"
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/pw", str(pkg.parent))
    assert res.exit_code == 0, res.output
    qid = _qid_of(case_dir, "archive")
    assert "password" in next(q for q in _state(case_dir) if q["id"] == qid)["text"]
    assert _answer(cfg, case_dir, qid, "wrong-password").exit_code == 0
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/pw", str(pkg.parent)).exit_code == 0
    q = next(x for x in _state(case_dir) if x["id"] == qid)
    assert q["status"] == "open" and "not accepted" in q["text"]  # the same question, asked again
    assert _answer(cfg, case_dir, qid, pw).exit_code == 0
    secret = case_dir / "_system" / "state" / "secrets" / qid
    assert secret.is_file()  # one-time file until the next run uses it
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/pw", str(pkg.parent))
    assert res.exit_code == 0, res.output
    assert not secret.exists()  # deleted after use
    man = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))
    assert any(i.get("parent_evidence") for i in man["items"])  # unpacked this time
    q = next(x for x in _state(case_dir) if x["id"] == qid)
    assert q["status"] == "answered" and q["applied"] is True
    for p in case_dir.rglob("*"):
        if p.is_file():
            blob = p.read_bytes()
            assert pw.encode() not in blob and b"wrong-password" not in blob, p
            if p.suffix == ".zip":  # zip members are compressed: look inside
                import zipfile
                with zipfile.ZipFile(p) as z:
                    for n in z.namelist():
                        assert pw.encode() not in z.read(n)
    assert pw not in res.stderr and pw not in res.stdout


# ---- Plan E Task 9: logs end to end --------------------------------------------------------------

def _logs_playbooks(monkeypatch):
    """Real log playbooks; EVTX parsed with a fake reader; the raw image gets hash + media_hash only."""
    from dfir.pipeline.playbooks import load_playbook as real
    fake = runner.load_playbook

    def load(name, **kw):
        if name == "log_source":
            return real(name, **kw)
        if name == "evtx_logs":
            return Playbook(name, [PlaybookStep("hash", "hash", timeout_s=None),
                                   PlaybookStep("evtx_parse", "fake_evtx_parse", needs=["hash"])])
        if name == "windows_disk":
            return Playbook(name, [PlaybookStep("hash", "hash", timeout_s=None),
                                   PlaybookStep("media_hash", "media_hash", needs=["hash"],
                                                when="acquisition_log", timeout_s=None)])
        return fake(name, **kw)
    monkeypatch.setattr(runner, "load_playbook", load)


def _build_log_evidence(root: Path) -> dict:
    import hashlib
    import zipfile
    files = {}

    def put(rel, data):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        files[rel] = p
        return p

    put("crowdstrike/fdr.jsonl", (_FIXLOGS / "crowdstrike_fdr.jsonl").read_bytes())
    for d in (16, 17, 18):
        put(f"zscaler/web-{d}.csv", _zs_csv(d))
    put("linux/auth.log", (_FIXLOGS / "auth.log").read_bytes())
    put("misc/mystery.csv", "alpha,beta,gamma\n" + "".join(f"v{i},w{i * 7},zz{i}\n" for i in range(12)))
    auto = (_FIXLOGS / "autoruns.csv").read_text(encoding="utf-8")
    put("autoruns/autoruns-WS01.csv", b"\xff\xfe" + auto.encode("utf-16-le"))
    put("autoruns/autorunsc-DC01.csv", b"\xff\xfe" + auto.replace("Updater", "Updater2").encode("utf-16-le"))
    put("README.txt", "Triage package notes.\nCollected by the response team on site.\n"
                      "Please keep this folder together with the images.\nContact the case lead for access.\n"
                      "Nothing in here is parsed.\n")
    zp = root / "pkg" / "triage-DC01.zip"
    zp.parent.mkdir(parents=True)
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("uploads/auto/C%3A/Windows/System32/winevt/Logs/Security.evtx", b"ElfFile\x00" + bytes(200))
    files["pkg/triage-DC01.zip"] = zp
    img = bytes(510) + b"\x55\xaa" + bytes(range(256)) * 20  # a few KB, MBR signature -> raw_disk
    put("images/HOST9.dd", img)
    md5, sha1 = hashlib.md5(img).hexdigest(), hashlib.sha1(img).hexdigest()
    put("images/HOST9.dd.txt",
        "Created By AccessData\u00ae FTK\u00ae Imager 9.9.9.9\n\nCase Information:\nAcquired using: ADI9.9.9.9\n\n"
        "Information for E:\\HOST9\\HOST9:\n\n[Computed Hashes]\n"
        f" MD5 checksum:    {md5}\n SHA1 checksum:   {sha1}\n\n"
        "Image Information:\n Acquisition started:   Thu Jan 02 03:04:05 2031\n Segment list:\n"
        "  E:\\HOST9\\HOST9.dd\n\nImage Verification Results:\n Verification started:  Thu Jan 02 03:14:15 2031\n"
        f" MD5 checksum:    {md5} : verified\n SHA1 checksum:   {sha1} : verified\n")
    put("images/HOST9.dd.csv", (_FIXLOGS / "ftk_listing.csv").read_bytes())
    return files


def _logs_by_type(case_dir) -> dict:
    out = {}
    for i in _manifest_src(case_dir):
        out.setdefault(i["log_type"], []).append(i)
    return out


def test_logs_full_run(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _logs_playbooks(monkeypatch)
    root = tmp_path / "triage"
    files = _build_log_evidence(root)
    before = {k: p.read_bytes() for k, p in files.items()}
    case_dir = tmp_path / "cases" / "lg"
    args = ("--case-dir", "cases/lg", "--log-tz", "zscaler=UTC", "--log-tz", "linux=UTC",
            "--log-year", "linux=2020", str(root))
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, *args)
    assert res.exit_code == 0, res.output
    srcs = _logs_by_type(case_dir)
    assert {"crowdstrike_fdr", "zscaler_nss_web_csv", "linux_auth", "generic_csv", "windows_evtx",
            "ftk_listing"} <= set(srcs)
    assert len(srcs["sysinternals_autoruns_csv"]) == 2
    assert {s["host"] for s in srcs["sysinternals_autoruns_csv"]} == {"WS01", "DC01"}
    assert len(srcs["zscaler_nss_web_csv"]) == 1 and len(srcs["zscaler_nss_web_csv"][0]["members"]) == 3
    labels = [i["label"] for i in _manifest_src(case_dir)]
    assert all(l.startswith("L") for l in labels) and len(set(labels)) == len(labels)
    # 03_parsed per source and category
    for s in _manifest_src(case_dir):
        if s["log_type"] in ("generic_csv", "ftk_listing"):
            continue
        csvs = list((case_dir / "03_parsed" / s["label"]).rglob("*.csv"))
        assert csvs, s["label"]
    man = json.loads((case_dir / "_system" / "manifest.json").read_text(encoding="utf-8"))
    # README.txt: listed as a text document, never parsed, never asked about
    (readme,) = [i for i in man["items"] if i["path"].endswith("README.txt")]
    assert readme["kind"] == "text_document" and not readme.get("source_key")
    md = (case_dir / "QUESTIONS.md").read_text(encoding="utf-8")
    assert "README.txt" not in md
    qs = [q for q in _state(case_dir) if q["status"] == "open"]
    assert sorted(q["kind"] for q in qs) == ["host", "log_type", "timezone", "timezone"]
    tz_srcs = {q["evidence_id"] for q in qs if q["kind"] == "timezone"}
    assert tz_srcs == {s["evidence_id"] for s in srcs["sysinternals_autoruns_csv"]}
    (unk,) = srcs["generic_csv"]
    assert unk["log_status"] == "unknown" and "mystery.csv" in md
    # register: log types and the acquisition match
    reg = (case_dir / "01_evidence" / "evidence_register.csv")
    import csv
    with reg.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    types = {r["label"]: (r.get("log_type") or "").split(" ")[0] for r in rows}
    assert {"windows_evtx", "zscaler_nss_web_csv", "crowdstrike_fdr", "linux_auth", "ftk_listing",
            "generic_csv", "sysinternals_autoruns_csv"} <= set(types.values())
    (img,) = [i for i in man["items"] if i["path"].endswith("HOST9.dd")]
    assert img["acquisition_match"] == "match" and img["acquisition_log"] and img["acquisition_listing"]
    assert [r["acquisition_match"] for r in rows if r["label"] == img["label"]] == ["match"]
    # every written file is declared
    from dfir.activity_export import read_activity
    acts = list(read_activity(case_dir))
    assert not [r for r in acts if r["action"] == "inventory"], "undeclared files"
    # answer both timezones, re-run: each Autoruns source re-parsed once; totals stable on a third run
    ids = [s["evidence_id"] for s in srcs["sysinternals_autoruns_csv"]]
    steps = json.loads((case_dir / "_system" / "state" / "steps.json").read_text(encoding="utf-8"))
    for i in ids:  # the short category-heading row is kept (padded), nothing is skipped
        lp = steps[i]["log_parse"]
        assert lp["status"] == "done" and "skipped 0" in " ".join(lp["notes"]), lp
    before_counts = _events_by_eid(case_dir)
    assert before_counts[srcs["windows_evtx"][0]["evidence_id"]] == 2  # the EVTX inside the zip
    assert all(before_counts[i] >= 1 for i in ids)
    for q in qs:
        if q["kind"] == "timezone":
            assert _answer(cfg, case_dir, "--tz", q["id"], "+02:00").exit_code == 0
    totals = []
    for _ in range(2):
        _router(monkeypatch, {"fake": lambda c: _good_model()})
        r = _run(cfg, *args)
        assert r.exit_code == 0, r.output
        totals.append(_events_by_eid(case_dir))
    changed = _changed_ids(case_dir)
    assert sorted(changed) == sorted(ids)  # once each, nothing else re-parsed
    assert totals[0] == totals[1] == before_counts
    assert {s["log_tz"] for s in _logs_by_type(case_dir)["sysinternals_autoruns_csv"]} == {"+02:00"}
    assert not [q for q in _state(case_dir) if q["status"] == "open" and q["kind"] == "timezone"]
    assert all(p.read_bytes() == before[k] for k, p in files.items())  # evidence untouched
    assert not [r for r in read_activity(case_dir) if r["action"] == "inventory"], "undeclared files"
