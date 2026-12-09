"""The artifact and malware-analysis skills (EZ artifact families, capa, FLOSS, YARA hits)."""
from __future__ import annotations

import re
from pathlib import Path

from dfir.team.roles import FAMILIES, OTHER, specialist
from dfir.team.skills import SkillLibrary

TOOL_SKILLS = {
    "ez-execution-prefetch", "ez-amcache-shimcache", "ez-shellbags", "ez-lnk-jumplists",
    "ez-registry-persistence", "ez-mft-usn-timeline", "ez-srum", "ez-recycle-bin", "ez-browser-history",
    "ez-windows-timeline", "capa-capabilities", "floss-strings", "yara-hits",
}
ROLES = ["examiner", "specialist", "malware_analyst", "correlation_analyst", "lead"]
SECTIONS = ("## Goal", "## What the artifact proves (and does not)", "## Where it is in the case",
            "## Steps", "## Using tool_run", "## What confirms", "## What rules out", "## Pitfalls")

# The artifact names the pipeline emits, as Tasks 5-7 (EZ steps), their Dissect fallbacks (the Dissect
# plugin names in the catalog's engine keys) and Task 12 (yara_scan) write them.
EMITTED = {
    # PECmd (ez_pecmd); Dissect fallback: prefetch
    "prefetch", "prefetch.run",
    # EvtxECmd (ez_evtxecmd); MFTECmd (ez_mftecmd); Dissect fallbacks: evtx, mft.records, usnjrnl
    "evtx", "mft", "usnjrnl", "mft.records",
    # AmcacheParser (ez_amcacheparser): amcache.<CSV kind in snake case>; Dissect fallback below
    "amcache.unassociated_file_entries", "amcache.associated_file_entries", "amcache.program_entries",
    "amcache.short_cuts", "amcache.device_containers", "amcache.device_pnps", "amcache.drive_binaries",
    "amcache.driver_packages", "amcache.old_format_unassociated_file_entries",
    "amcache.applications", "amcache.application_files",
    # AppCompatCacheParser (ez_appcompatcacheparser); RecentFileCacheParser (ez_recentfilecacheparser)
    "shimcache", "recentfilecache",
    # RECmd (ez_recmd): registry.<Category of the batch file in snake case>; Dissect fallback plugins
    "registry.autoruns", "registry.program_execution", "registry.services", "registry.threat_hunting",
    "registry.user_activity", "registry.installed_software", "registry.system_info", "registry.user_accounts",
    "registry.devices", "registry.network_shares", "registry.cloud_storage", "registry.other",
    "runkeys", "services", "userassist", "bam", "mru.opensave", "mru.lastvisited", "mru.recentdocs",
    "mru.run", "mru.acmru", "mru.mstsc", "mru.networkdrive", "mru.msoffice",
    # LECmd, JLECmd, SBECmd, RBCmd (ez_lecmd, ez_jlecmd, ez_sbecmd, ez_rbcmd)
    "lnk", "jumplist.auto", "jumplist.custom", "shellbags", "recyclebin",
    # SrumECmd (ez_srumecmd): sru.<table kind in snake case>; Dissect fallback below
    "sru.network_usages", "sru.network_connections", "sru.app_resource_use_info", "sru.push_notifications",
    "sru.energy_usage", "sru.app_timeline_provider", "sru.vfuprov",
    "sru.application", "sru.network_data", "sru.network_connectivity",
    # SQLECmd (ez_sqlecmd): browser.<map> for Chromium/Edge/Firefox maps, else sqlite.<map>
    "browser.chromium_browser_history_visits", "browser.chromium_browser_downloads",
    "browser.chromium_browser_keyword_searches", "browser.edge_browser_navigation_history",
    "browser.firefox_history", "browser.history", "sqlite.windows_activities_cache_db",
    # WxTCmd (ez_wxtcmd); Dissect fallback: activitiescache
    "windows_timeline.activity", "windows_timeline.operation", "windows_timeline.package", "activitiescache",
    # yara_scan (Task 12)
    "yara",
}
# the families of names built from a tool's output (LIKE '<prefix>%')
PREFIXES = {"prefetch.", "amcache.", "registry.", "jumplist.", "sru.", "browser.", "sqlite.",
            "windows_timeline.", "mft."}

_EQ = re.compile(r"\bartifact\s*=\s*'([^']*)'", re.I)
_LIKE = re.compile(r"\bartifact\s+(?:I?LIKE)\s+'([^']*)'", re.I)
_IN = re.compile(r"\bartifact\s+IN\s*\(([^)]*)\)", re.I)


def _lib() -> SkillLibrary:
    return SkillLibrary.load()


def test_tool_skills_load_without_problems():
    lib = _lib()
    assert lib.problems == []
    assert TOOL_SKILLS <= set(lib.names())
    for name in TOOL_SKILLS:
        s = lib.get(name)
        assert s.source == "builtin", name
        assert s.roles == ROLES, name
        assert s.families == [], name  # a family would hide it from every role without one
        assert s.description.endswith("."), name
        for head in SECTIONS:
            assert head in s.body, f"{name}: {head}"
        assert "tool_run" in s.body and '"input_path"' in s.body, name


def test_tool_skills_visible_to_specialists_and_examiner():
    lib = _lib()
    for role in ("examiner", "malware_analyst", "correlation_analyst", "lead"):
        assert TOOL_SKILLS <= {s.name for s in lib.for_role(role)}, role
    for fam in (*FAMILIES, OTHER):
        r = specialist(fam)
        assert TOOL_SKILLS <= {s.name for s in lib.for_role(r.name, r.family)}, r.name
    for role in ("reviewer", "quality_auditor", "report_writer", "evidence_officer", "researcher"):
        assert not TOOL_SKILLS & {s.name for s in lib.for_role(role)}, role


def test_tool_skills_name_real_artifacts():
    lib = _lib()
    for name in sorted(TOOL_SKILLS):
        body = lib.get(name).body
        exact = _EQ.findall(body)
        for group in _IN.findall(body):
            exact += re.findall(r"'([^']*)'", group)
        likes = _LIKE.findall(body)
        assert exact or likes, f"{name}: no artifact filter in its SQL"
        for a in exact:
            assert a in EMITTED, f"{name}: artifact = {a!r} is not an emitted name"
        for pat in likes:
            stem = pat[:-1]
            assert pat.endswith("%") and "%" not in stem, f"{name}: LIKE {pat!r} is not '<prefix>%'"
            assert stem in PREFIXES or stem in EMITTED, f"{name}: LIKE {pat!r} is not an emitted prefix"


def test_emitted_list_matches_the_mappers():
    """The names kept in this test are the ones the mappers build (spot checks)."""
    from dfir.eztools.catalog import ENGINE_KEYS
    from dfir.parsers.ez_tools_a import _snake
    from dfir.parsers.ez_tools_b import _SRU_COUNTERS, EzSQLECmd

    for _key, (_tool, _prefixes, fallback) in ENGINE_KEYS.items():
        assert set(fallback) <= EMITTED, fallback
    for kind in _SRU_COUNTERS:
        if kind not in ("processor_time", "size_in_bytes", "total_used", "network_bytes"):
            assert f"sru.{kind}" in EMITTED, kind
    for cat in ("Autoruns", "Program Execution", "Services", "Threat Hunting", "User Activity",
                "Installed Software"):
        assert f"registry.{_snake(cat)}" in EMITTED, cat
    for kind in ("UnassociatedFileEntries", "ProgramEntries", "ShortCuts", "DriveBinaries"):
        assert f"amcache.{_snake(kind)}" in EMITTED, kind
    mid = "1f37cc07-2b10-4c80-b845-84708e4f7429"
    for csv, art in (("ChromiumBrowser_HistoryVisits", "browser.chromium_browser_history_visits"),
                     ("ChromiumBrowser_Downloads", "browser.chromium_browser_downloads"),
                     ("EdgeBrowser_NavigationHistory", "browser.edge_browser_navigation_history"),
                     ("Firefox_History", "browser.firefox_history")):
        assert EzSQLECmd._artifact(Path(f"20260115000000_{csv}_{mid}.csv")) == art
        assert art in EMITTED
