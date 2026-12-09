"""Role registry, roster planning and prompt loading for the agent team."""
from __future__ import annotations

from dataclasses import dataclass
from importlib import resources

FAMILIES = ("eventlogs", "execution_persistence", "filesystem", "browser", "edr",
            "proxy", "linux_logs", "web", "cloud")
# Catch-all specialist family: events whose family is NULL, 'other' or not in FAMILIES.
OTHER = "other"
_OTHER_TEXT = "other (uncategorised or unknown-family data)"


@dataclass(frozen=True)
class Role:
    name: str
    base: str
    title: str
    phases: tuple[str, ...]
    tools: tuple[str, ...]
    family: str | None = None


_ALL = ("identification", "preservation", "examination", "analysis", "reporting")

ROLES: dict[str, Role] = {r.name: r for r in (
    Role("lead", "lead", "Lead Analyst", _ALL,
         ("case_overview", "task_board", "findings", "sql", "search", "timeline",
          "detections", "load_skill", "create_task", "decide_task")),
    Role("evidence_officer", "evidence_officer", "Evidence Officer",
         ("identification", "preservation"),
         ("case_overview", "evidence_register", "step_results", "load_skill", "propose_task")),
    Role("examiner", "examiner", "Examiner", ("examination",),
         ("case_overview", "evidence_register", "step_results", "tool_run", "load_skill", "propose_task")),
    Role("researcher", "researcher", "Researcher", ("examination", "analysis"),
         ("search", "web_lookup", "load_skill", "propose_task")),
    Role("malware_analyst", "malware_analyst", "Malware Analyst", ("analysis",),
         ("sql", "search", "tool_run", "load_skill", "propose_finding", "propose_task")),
    Role("correlation_analyst", "correlation_analyst", "Correlation Analyst", ("analysis",),
         ("sql", "search", "timeline", "detections", "findings", "load_skill",
          "propose_finding")),
    Role("reviewer", "reviewer", "Reviewer", ("analysis", "reporting"),
         ("sql", "search", "timeline", "detections", "load_skill")),
    Role("quality_auditor", "quality_auditor", "Quality Auditor", _ALL,
         ("gate_checklist", "task_board", "findings", "evidence_register", "step_results",
          "load_skill", "propose_task")),
    Role("report_writer", "report_writer", "Report Writer", ("analysis", "reporting"),
         ("findings", "load_skill")),
)}

# tool_run is only built when the toolbox has the case folder and an agent tool is available
_SPECIALIST_TOOLS = ("sql", "search", "timeline", "detections", "tool_run", "load_skill",
                     "propose_finding", "propose_task")


def specialist(family: str) -> Role:
    if family not in FAMILIES and family != OTHER:
        raise ValueError(f"unknown family: {family!r}")
    return Role(f"specialist-{family}", "specialist", f"Specialist Analyst ({family})",
                ("analysis",), _SPECIALIST_TOOLS, family)


def family_of(value: str | None) -> str:
    """The specialist family that analyses events with this ``family`` column value."""
    return value if value in FAMILIES else OTHER


def family_scope(family: str) -> tuple[str, list]:
    """SQL condition (bound parameters) selecting the events of a specialist's family."""
    if family == OTHER:
        marks = ", ".join("?" for _ in FAMILIES)
        return f"(family IS NULL OR family NOT IN ({marks}))", list(FAMILIES)
    return "family = ?", [family]


def role_by_name(name: str) -> Role:
    if name in ROLES:
        return ROLES[name]
    if name.startswith("specialist-"):
        return specialist(name[len("specialist-"):])
    raise ValueError(f"unknown role: {name!r}")


def plan_roster(family_counts: dict[str, int], suspicious_binaries: int = 0) -> list[Role]:
    """Roster for the case. ``family_counts`` holds event counts per FAMILIES name and, under
    ``"other"``, the count of events with a NULL, 'other' or unknown family (the caller sums them).

    The catch-all ``specialist-other`` does not count toward the Correlation Analyst: its events
    have no reliable family, and the correlation citation check counts distinct non-NULL families,
    so a "link" to uncategorised data could not be shown to span two families."""
    roster = [ROLES[n] for n in ("lead", "evidence_officer", "examiner", "researcher",
                                 "reviewer", "quality_auditor", "report_writer")]
    specs = [specialist(f) for f in FAMILIES if (family_counts.get(f) or 0) > 0]
    roster.extend(specs)
    if (family_counts.get(OTHER) or 0) > 0:
        roster.append(specialist(OTHER))
    if len(specs) >= 2:
        roster.append(ROLES["correlation_analyst"])
    if suspicious_binaries > 0:
        roster.append(ROLES["malware_analyst"])
    return roster


def _read(name: str) -> str:
    return (resources.files("dfir.prompts") / "team" / name).read_text(encoding="utf-8")


def load_prompt(role: Role) -> str:
    text = _read(f"{role.base}.md") + "\n\n" + _read("_common.md")
    if not role.family:
        return text
    head, _, body = text.partition("\n")  # the "Role: <title>" line keeps the bare family name
    long = _OTHER_TEXT if role.family == OTHER else role.family
    return head.replace("{family}", role.family) + "\n" + body.replace("{family}", long)


def load_voter_prompt() -> str:
    return _read("voter.md") + "\n\n" + _read("_common.md")
