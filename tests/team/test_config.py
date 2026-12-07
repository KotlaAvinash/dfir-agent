from pathlib import Path

import pytest

from dfir.settings import Settings, load_settings
from dfir.team.config import TeamSettings

REPO_SETTINGS = Path(__file__).resolve().parents[2] / "config" / "settings.yaml"


def _write(tmp_path, text):
    (tmp_path / "config").mkdir(exist_ok=True)
    p = tmp_path / "config" / "settings.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_settings_agent_mode_defaults_single():
    s = Settings(workers=1, tools={})
    assert s.agent_mode == "single" and s.team == {}


def test_load_settings_rejects_bad_agent_mode(tmp_path):
    with pytest.raises(ValueError, match="agent_mode"):
        load_settings(_write(tmp_path, "workers: 1\nagent_mode: swarm\n"))


def test_load_settings_rejects_bad_research_policy(tmp_path):
    with pytest.raises(ValueError, match="research_policy"):
        load_settings(_write(tmp_path, "workers: 1\nteam:\n  research_policy: Z\n"))


def test_load_settings_accepts_team_mode(tmp_path):
    s = load_settings(_write(tmp_path, "workers: 1\nagent_mode: team\nteam:\n  votes: 5\n"))
    assert s.agent_mode == "team" and s.team == {"votes": 5}


def test_repo_settings_yaml_still_loads():
    s = load_settings(REPO_SETTINGS)
    assert s.agent_mode == "single"
    assert TeamSettings.from_settings(s).votes == 3


def test_team_settings_defaults():
    t = TeamSettings.from_settings(Settings(workers=1, tools={}))
    assert (t.max_rounds, t.max_debate_rounds, t.votes, t.max_agents_parallel) == (3, 2, 3, 1)
    assert t.cost_limit_usd == 25.0 and t.token_limit == 5_000_000
    assert t.research_policy == "A" and t.max_witnesses == 2 and t.skills_dir is None
    assert t.steps == {"lead": 40, "evidence_officer": 15, "examiner": 10, "specialist": 30,
                       "researcher": 15, "malware_analyst": 20, "correlation_analyst": 25,
                       "reviewer": 12, "quality_auditor": 12, "report_writer": 10}


def test_team_settings_steps_merge():
    s = Settings(workers=1, tools={}, team={"steps": {"reviewer": 5}})
    t = TeamSettings.from_settings(s)
    assert t.steps["reviewer"] == 5 and t.steps["lead"] == 40


def test_team_settings_unknown_key_raises():
    with pytest.raises(ValueError, match="bogus"):
        TeamSettings.from_settings(Settings(workers=1, tools={}, team={"bogus": 1}))


@pytest.mark.parametrize("team", [{"votes": 0}, {"max_rounds": "x"}, {"steps": {"lead": 0}},
                                  {"research_policy": "D"}, {"cost_limit_usd": 0}])
def test_team_settings_invalid_values_raise(team):
    with pytest.raises(ValueError):
        TeamSettings.from_settings(Settings(workers=1, tools={}, team=team))


@pytest.mark.parametrize("n", [1, 2])
def test_team_settings_votes_at_least_three(n):
    with pytest.raises(ValueError, match="team.votes must be an integer >= 3"):
        TeamSettings.from_settings(Settings(workers=1, tools={}, team={"votes": n}))
    assert TeamSettings.from_settings(Settings(workers=1, tools={}, team={"votes": 3})).votes == 3


@pytest.mark.parametrize("text, match", [("team:\n  max_rond: 3\n", "max_rond"),
                                          ("team:\n  votes: 2\n", "votes"),
                                          ("team:\n  steps:\n    lead: 0\n", "steps.lead")])
def test_load_settings_validates_team_block(tmp_path, text, match):
    with pytest.raises(ValueError, match=match):
        load_settings(_write(tmp_path, "workers: 1\n" + text))


def test_team_settings_skills_dir():
    t = TeamSettings.from_settings(Settings(workers=1, tools={}, team={"skills_dir": "skills"}))
    assert t.skills_dir == Path("skills")


def test_steps_for_specialist_family():
    t = TeamSettings.from_settings(Settings(workers=1, tools={}))
    assert t.steps_for("specialist-browser") == 30
    assert t.steps_for("specialist") == 30
    assert t.steps_for("lead") == 40
