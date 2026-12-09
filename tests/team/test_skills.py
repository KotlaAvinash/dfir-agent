from __future__ import annotations

from pathlib import Path

from dfir.team.skills import SkillLibrary

STARTER = {
    "qa-identification", "qa-preservation", "qa-examination", "qa-analysis",
    "qa-reporting", "hypothesis-testing", "reviewing-findings", "writing-findings",
}
# the artifact and malware-analysis skills (tests/team/test_skills_tools.py)
TOOL_SKILLS = {
    "ez-execution-prefetch", "ez-amcache-shimcache", "ez-shellbags", "ez-lnk-jumplists",
    "ez-registry-persistence", "ez-mft-usn-timeline", "ez-srum", "ez-recycle-bin", "ez-browser-history",
    "ez-windows-timeline", "capa-capabilities", "floss-strings", "yara-hits",
}
BUILTIN = STARTER | TOOL_SKILLS


def _write(root: Path, folder: str, text: str) -> None:
    d = root / folder
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(text, encoding="utf-8", newline="\n")


def _skill_text(name: str, extra: str = "", desc: str = "A user skill.") -> str:
    return f"---\nname: {name}\ndescription: {desc}\n{extra}---\nBody of {name}.\n"


def test_builtin_starter_set_loads():
    lib = SkillLibrary.load()
    assert set(lib.names()) == BUILTIN
    assert lib.problems == []
    qa =lib.get("qa-examination")
    assert qa is not None and qa.roles == ["quality_auditor"] and qa.source == "builtin"
    for name in STARTER:
        assert 30 <= len(lib.get(name).body.splitlines()) <= 80, name
    assert lib.get("hypothesis-testing").roles == ["lead", "specialist", "correlation_analyst"]
    assert lib.get("reviewing-findings").roles == ["reviewer"]
    assert lib.get("writing-findings").roles == ["specialist", "malware_analyst", "correlation_analyst"]


def test_user_skill_overrides_builtin(tmp_path):
    _write(tmp_path, "writing-findings", _skill_text("writing-findings", desc="Mine."))
    _write(tmp_path, "extra-skill", _skill_text("extra-skill"))
    lib = SkillLibrary.load(tmp_path)
    assert lib.problems == []
    assert lib.get("writing-findings").description == "Mine."
    assert lib.get("writing-findings").source == "user"
    assert "extra-skill" in lib.names()
    assert len(lib.names()) == len(BUILTIN) + 1


def test_bad_frontmatter_recorded_not_raised(tmp_path):
    _write(tmp_path, "no-front", "just text, no frontmatter\n")
    _write(tmp_path, "bad-yaml", "---\nname: [unclosed\n---\nbody\n")
    _write(tmp_path, "no-desc", "---\nname: no-desc\n---\nbody\n")
    _write(tmp_path, "bad-roles", _skill_text("bad-roles", "roles: reviewer\n"))
    _write(tmp_path, "BadName", _skill_text("BadName"))
    lib = SkillLibrary.load(tmp_path)
    assert len(lib.problems) == 5
    assert set(lib.names()) == BUILTIN


def test_name_must_match_folder(tmp_path):
    _write(tmp_path, "folder-a", _skill_text("other-name"))
    lib = SkillLibrary.load(tmp_path)
    assert lib.get("other-name") is None and lib.get("folder-a") is None
    assert len(lib.problems) == 1 and "folder-a" in lib.problems[0]


def test_oversize_skill_rejected(tmp_path):
    _write(tmp_path, "big-one", _skill_text("big-one") + "x" * 70000)
    lib = SkillLibrary.load(tmp_path)
    assert lib.get("big-one") is None
    assert len(lib.problems) == 1


def test_for_role_base_role_and_family(tmp_path):
    _write(tmp_path, "browser-tips", _skill_text("browser-tips", "roles: [specialist]\nfamilies: [browser]\n"))
    lib = SkillLibrary.load(tmp_path)
    browser = [s.name for s in lib.for_role("specialist-browser", "browser")]
    assert "browser-tips" in browser and "hypothesis-testing" in browser
    logs = [s.name for s in lib.for_role("specialist-eventlogs", "eventlogs")]
    assert "browser-tips" not in logs and "hypothesis-testing" in logs
    assert "qa-analysis" not in browser
    assert browser == sorted(browser)
    assert [s.name for s in lib.for_role("quality_auditor")][:1] == ["qa-analysis"]


def test_catalog_text(tmp_path):
    lib = SkillLibrary.load()
    cat = lib.catalog("reviewer")
    assert cat.startswith("- reviewing-findings: ")
    assert len(cat.splitlines()) == 1
    assert lib.catalog("nobody") == "(no skills)"
