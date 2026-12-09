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
    assert "tool_run" in ROLES["examiner"].tools and "tool_run" in ROLES["malware_analyst"].tools
    assert "web_lookup" in ROLES["researcher"].tools
    assert ROLES["report_writer"].tools == ("findings", "load_skill")


TR_FAKE = "import sys\nprint('fake')\n"


@pytest.mark.skipif(__import__("os").name != "nt", reason="registry cli tools are Windows tools")
def test_tool_run_roles(tmp_path):
    """examiner, every specialist and malware_analyst get `tool_run` (through TeamEnv.run_role, which
    passes the case); the other roles and the team lead do not; voters get no tools at all."""
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # tests/: toolreg.fakes
    from toolreg.fakes import sha256, spaced, write_cmd_tool, write_lock

    from dfir.case import Case
    from dfir.llm.fake import FunctionModel
    from dfir.llm.types import Turn
    from dfir.settings import Settings
    from dfir.store.schema import open_agent_store, open_store
    from dfir.team.board import TaskBoard
    from dfir.team.budget import Budget
    from dfir.team.config import TeamSettings
    from dfir.team.env import TeamEnv
    from dfir.team.models import StaticModels
    from dfir.team.records import TeamRecords
    from dfir.team.skills import SkillLibrary
    from dfir.team.toolbox import TeamContext
    from dfir.team.votes import VoteQuestion, cast_votes
    from dfir.toolreg import status as tstatus

    tstatus.clear_caches()
    base = spaced(tmp_path)
    root = base / "tools root"
    cmd = write_cmd_tool(root / "capa", "capa", TR_FAKE)
    write_lock(root, {"capa": {"exe": cmd.name, "exe_sha256": sha256(cmd.read_bytes()), "version": "1"}})
    settings = Settings(workers=1, tools={}, tools_dir=root)
    case = Case.open(base / "cases", "c1")
    open_store(case.db_path).close()
    con = open_agent_store(case.db_path)
    try:
        model = FunctionModel(lambda state: Turn('done\n```json\n{"decision": "supported", "reason": "r"}\n```',
                                                 [], "end", {"input_tokens": 1, "output_tokens": 1}))
        with_tool = [ROLES["examiner"], ROLES["malware_analyst"], *(specialist(f) for f in (*FAMILIES, OTHER))]
        without = [ROLES[n] for n in ("lead", "reviewer", "quality_auditor", "report_writer", "researcher",
                                      "correlation_analyst", "evidence_officer")]
        roster = with_tool + without
        rec = TeamRecords(case.dir / "team")
        ctx = TeamContext(TaskBoard(rec), rec, SkillLibrary.load(), [r.name for r in roster])
        env = TeamEnv(con, case, settings, TeamSettings(), StaticModels(default=model, voters=[model]), rec,
                      ctx.board, Budget(5_000_000, 25.0, {}), ctx, roster)
        for role in roster:
            n = len(model.conversations)
            run = env.run_role(role, "task")
            assert run.result.status != "model_error", (role.name, run.result.error)
            names = {s.name for s in model.conversations[n].tools}
            assert ("tool_run" in names) == (role in with_tool), role.name
            assert ("tool_run" in role.tools) == (role in with_tool), role.name
        n = len(model.conversations)
        cast_votes(env, "d1", VoteQuestion("finding:1", "claim", "evidence", "no debate"))
        voters = model.conversations[n:]
        assert len(voters) == TeamSettings().votes and all(c.tools == [] for c in voters)
    finally:
        con.close()
        tstatus.clear_caches()
