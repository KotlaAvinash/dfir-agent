"""agent_mode switch in `dfir run`: single mode runs the lead exactly as before, team mode runs the team."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))  # tests/: reuse the CLI e2e setup
import test_cli_e2e as e2e  # noqa: E402

from dfir import cli  # noqa: E402
from dfir.agents.loop import AgentResult  # noqa: E402
from dfir.llm.fake import FunctionModel  # noqa: E402
from dfir.llm.types import Turn  # noqa: E402
from dfir.team import orchestrator  # noqa: E402

env = e2e.env  # the fixture


def _no_team(*a, **k):
    raise AssertionError("run_team must not be called in single mode")


def test_cli_single_mode_unchanged(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    e2e._router(monkeypatch, {"fake": lambda c: e2e._good_model()})
    monkeypatch.setattr(orchestrator, "run_team", _no_team)
    calls = []
    real = cli.run_lead

    def spy(*a, **k):
        calls.append(a)
        return real(*a, **k)
    monkeypatch.setattr(cli, "run_lead", spy)
    res = e2e._run(cfg, "--case-dir", "cases/t 1", "--brief", str(brief), str(ev))
    assert res.exit_code == 0, res.output
    assert len(calls) == 1
    case_dir = tmp_path / "cases" / "t 1"
    st = next(case_dir.rglob("lead.json"))
    assert json.loads(st.read_text(encoding="utf-8"))["status"] == "done"
    assert not list(case_dir.rglob("team.json"))
    md = e2e._report(tmp_path)
    assert "Exec summary" in md and "Suspicious test event" in md


def _team_cfg(cfg: Path) -> None:
    p = cfg / "settings.yaml"
    p.write_text(p.read_text(encoding="utf-8") + "agent_mode: team\nteam:\n  max_rounds: 1\n",
                 encoding="utf-8")


def test_cli_team_mode_calls_run_team(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _team_cfg(cfg)
    model = FunctionModel(lambda s: Turn("Team member reporting: nothing to add.", [], "end",
                                         {"input_tokens": 1, "output_tokens": 1}))
    e2e._router(monkeypatch, {"fake": lambda c: model})
    monkeypatch.setattr(cli, "run_lead", lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("run_lead must not be called in team mode")))
    seen = {}
    real = orchestrator.run_team

    def spy(case, manifest, records, con, models, settings, **kw):
        seen.update(kw, models=models)
        return real(case, manifest, records, con, models, settings, **kw)
    monkeypatch.setattr(orchestrator, "run_team", spy)
    res = e2e._run(cfg, "--case-dir", "cases/t 1", "--brief", str(brief), str(ev))
    assert res.exit_code == 0, res.output
    assert type(seen["models"]).__name__ == "RouterModels"
    assert seen["round"] == 1 and seen["activity"] is not None
    assert seen["lessons_dir"] == Path(cfg) / "lessons"
    case_dir = tmp_path / "cases" / "t 1"
    st = next(case_dir.rglob("team.json"))
    data = json.loads(st.read_text(encoding="utf-8"))
    # every fake reply is plain text: default plan; the fake rows have no family, so the catch-all
    # specialist-other analyses them (uncategorised data is never left unanalysed)
    assert data["status"] == "done", data
    assert "default plan used" in data["final_text"]
    assert "specialist-other" in data["final_text"]
    team_dir = case_dir / "06_analysis" / "agents" / "team"
    tasks = [json.loads(x) for p in team_dir.glob("*/records/tasks.jsonl")
             for x in p.read_text(encoding="utf-8").splitlines()]
    other = [t for t in tasks if t["assigned_role"] == "specialist-other"]
    assert other and other[-1]["status"] == "done"
    assert list(team_dir.glob("*/specialist-other-*.jsonl"))
    assert not list(case_dir.rglob("lead.json"))
    summaries = list((case_dir / "06_analysis" / "agents" / "team").glob("*/summary.md"))
    assert len(summaries) == 1 and summaries[0].parent.name == seen["activity"].run_id
    md = e2e._report(tmp_path)
    assert "Team summary" in md
    assert model.conversations  # the fake models were used through the router


def test_cli_team_mode_skip_state_is_separate(env, monkeypatch):
    """A finished single-mode run does not make a later team-mode run skip (separate state)."""
    tmp_path, ev, brief, cfg = env
    e2e._router(monkeypatch, {"fake": lambda c: e2e._good_model()})
    assert e2e._run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 0
    _team_cfg(cfg)
    called = []
    monkeypatch.setattr(orchestrator, "run_team",
                        lambda *a, **k: called.append(1) or AgentResult("done", "team text", 1))
    res = e2e._run(cfg, "--case-dir", "cases/t 1", str(ev))
    assert res.exit_code == 0, res.output
    assert called == [1]
