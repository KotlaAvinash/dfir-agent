from __future__ import annotations

import re

import pytest

from dfir.team.roles import (
    FAMILIES, OTHER, ROLES, family_scope, load_prompt, load_voter_prompt, plan_roster, role_by_name,
    specialist,
)

ALWAYS = {"lead", "evidence_officer", "examiner", "researcher", "reviewer",
          "quality_auditor", "report_writer"}


def test_ten_roles_defined():
    assert set(ROLES) == ALWAYS | {"malware_analyst", "correlation_analyst"}
    assert len(ROLES) + 1 == 10  # plus the per-family specialist
    assert specialist("eventlogs").base == "specialist"
    assert role_by_name("lead") is ROLES["lead"]
    assert role_by_name("specialist-browser").family == "browser"


def test_plan_roster_from_families():
    names = {r.name for r in plan_roster({"eventlogs": 5, "browser": 0, "other": 0})}
    assert names == ALWAYS | {"specialist-eventlogs"}
    # uncategorised data gets the catch-all specialist; it does not count toward correlation
    names = {r.name for r in plan_roster({"eventlogs": 5, "browser": 0, "other": 9})}
    assert names == ALWAYS | {"specialist-eventlogs", "specialist-other"}
    names = {r.name for r in plan_roster({"other": 9})}
    assert names == ALWAYS | {"specialist-other"}
    names = {r.name for r in plan_roster({"eventlogs": 5, "browser": 2, None: 3, "x": 1})}
    assert names == ALWAYS | {"specialist-eventlogs", "specialist-browser", "correlation_analyst"}
    assert "malware_analyst" not in names
    names = {r.name for r in plan_roster({}, suspicious_binaries=2)}
    assert "malware_analyst" in names
    order = [r.name for r in plan_roster({"cloud": 1, "eventlogs": 1}) if r.family]
    assert order == ["specialist-eventlogs", "specialist-cloud"]


def test_specialist_unknown_family_raises():
    with pytest.raises(ValueError):
        specialist("mystery")
    with pytest.raises(ValueError):
        role_by_name("nobody")


def test_specialist_other_catch_all():
    r = role_by_name("specialist-other")
    assert r == specialist(OTHER) and r.base == "specialist" and r.family == "other"
    text = load_prompt(r)
    assert "other (uncategorised or unknown-family data)" in text
    sql, params = family_scope("other")
    assert sql == "(family IS NULL OR family NOT IN (" + ", ".join("?" for _ in FAMILIES) + "))"
    assert params == list(FAMILIES)
    assert family_scope("edr") == ("family = ?", ["edr"])


def test_every_role_has_prompt_with_common_section():
    roles = list(ROLES.values()) + [specialist(f) for f in (*FAMILIES, OTHER)]
    for role in roles:
        text = load_prompt(role)
        assert text.startswith(f"Role: {role.title}")
        assert "<evidence_data>" in text
        assert "{family}" not in text
    assert load_voter_prompt().startswith("Role: Voter")
    assert "<evidence_data>" in load_voter_prompt()


def test_prompt_json_contracts_present():
    lead = load_prompt(ROLES["lead"])
    for key in ('"hypotheses"', '"decisions"', '"reconsider"', '"objections_not_adopted"'):
        assert key in lead
    assert "needs_more_work" in load_voter_prompt()
    assert '"lessons"' in load_prompt(ROLES["quality_auditor"])
    assert '"position"' in load_prompt(ROLES["reviewer"])
    spec = load_prompt(specialist("eventlogs"))
    assert '"for" | "against" | "neutral"' in spec


def test_lead_prompt_decides_tasks_not_findings():
    lead = load_prompt(ROLES["lead"])
    assert "task or finding" not in lead and "propose tasks and findings; you decide" not in lead
    assert "Findings are decided by debate and independent votes" in lead


def test_role_names_path_safe():
    for role in list(ROLES.values()) + [specialist(f) for f in (*FAMILIES, OTHER)]:
        assert re.fullmatch(r"[a-z0-9_-]+", role.name)


def test_specialist_prompt_names_family():
    text = load_prompt(specialist("browser"))
    assert "browser" in text
    assert "Role: Specialist Analyst (browser)" in text


def test_voter_prompt_has_no_tools():
    text = load_voter_prompt()
    assert "You have no tools and no skills: answer from the material in this message only" in text
    all_tools = {t for r in ROLES.values() for t in r.tools}
    for tool in all_tools:
        assert f"`{tool}`" not in text


def test_every_prompt_names_its_tools():
    for role in list(ROLES.values()) + [specialist(f) for f in FAMILIES]:
        text = load_prompt(role)
        for tool in role.tools:
            assert f"`{tool}`" in text, (role.name, tool)


def test_choice_json_says_choose_one():
    for text in (load_voter_prompt(), load_prompt(ROLES["reviewer"]),
                 load_prompt(specialist("eventlogs"))):
        assert "Choose exactly one value" in text


def test_tools_match_design():
    assert ROLES["reviewer"].tools == ("sql", "search", "timeline", "detections", "load_skill")
    assert "web_lookup" in ROLES["researcher"].tools
    assert ROLES["report_writer"].tools == ("findings", "load_skill")
