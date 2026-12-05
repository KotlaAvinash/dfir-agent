from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


DEFAULT_TRIAGE_TARGETS = [
    "Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}",
    "Windows/AppCompat/Programs/Amcache.hve",
    "Users/*/NTUSER.DAT",
    "Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat",
    "Windows/Prefetch/*.pf",
    "Windows/System32/sru/SRUDB.dat",
    "$MFT",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent/*.lnk",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/*",
    "Windows/System32/Tasks/**",
    "Users/*/AppData/Local/Google/Chrome/User Data/*/{History,Cookies,Web Data,Login Data}",
    "Users/*/AppData/Local/Microsoft/Edge/User Data/*/{History,Cookies,Web Data}",
    "Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite",
    "Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
    "Windows/System32/wbem/Repository/*",
]

DEFAULT_ARTIFACT_CATEGORIES = {
    "evtx": "eventlogs", "hayabusa": "eventlogs",
    "prefetch": "execution", "amcache": "execution", "shimcache": "execution", "bam": "execution",
    "services": "persistence", "runkeys": "persistence", "tasks": "persistence",
    "autoruns": "persistence",
    "users": "accounts", "sam": "accounts",
    "mft": "filesystem", "usnjrnl": "filesystem", "lnk": "filesystem", "jumplist": "filesystem",
    "recyclebin": "filesystem",
    "browser": "browser", "registry": "registry",
}
DEFAULT_CATEGORY_FAMILIES = {
    "eventlogs": "eventlogs",
    "execution": "execution_persistence", "persistence": "execution_persistence",
    "registry": "execution_persistence", "accounts": "execution_persistence",
    "filesystem": "filesystem", "browser": "browser", "edr": "edr", "proxy": "proxy",
    "syslog": "linux_logs", "auth": "linux_logs", "web": "web", "cloud": "cloud", "other": "other",
}


@dataclass
class Settings:
    workers: int
    tools: dict[str, Path]
    dissect_plugins_fast: list[str] = field(default_factory=list)
    sql_row_cap: int = 200
    tool_output_chars: int = 20000
    agent_max_steps: int = 60
    step_timeout_s: int = 7200
    llm_max_retries: int = 5
    # context editing (clear_tool_uses): clear rarely and in bulk so the prompt cache survives
    llm_context_trigger_tokens: int = 600000
    llm_context_keep_tool_uses: int = 10
    llm_context_clear_at_least_tokens: int = 100000
    agent_db_memory_limit: str = "4GB"
    agent_db_threads: int = 4
    cases_root: Path | None = None
    probe_timeout_s: int = 120
    triage_targets: list[str] = field(default_factory=lambda: list(DEFAULT_TRIAGE_TARGETS))
    extract_max_bytes: dict[str, int] = field(
        default_factory=lambda: {"$MFT": 4294967296, "*": 2147483648})
    artifact_categories: dict[str, str] = field(
        default_factory=lambda: dict(DEFAULT_ARTIFACT_CATEGORIES))
    category_families: dict[str, str] = field(
        default_factory=lambda: dict(DEFAULT_CATEGORY_FAMILIES))

    def llm_model_defaults(self) -> dict:
        """Per-model config defaults handed to the model factories (entries in models.yaml win)."""
        return {"context_trigger_tokens": self.llm_context_trigger_tokens,
                "context_keep_tool_uses": self.llm_context_keep_tool_uses,
                "context_clear_at_least_tokens": self.llm_context_clear_at_least_tokens}


def load_settings(path: Path) -> Settings:
    """Load settings; relative tool paths resolve against the repo root (settings file's parent's parent)."""
    path = Path(path)
    root = path.parent.parent
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    tools = {}
    for name, p in (data.pop("tools", None) or {}).items():
        p = Path(p)
        tools[name] = p if p.is_absolute() else root / p
    if data.get("cases_root"):
        data["cases_root"] = Path(str(data["cases_root"])).expanduser()
    return Settings(tools=tools, **data)
