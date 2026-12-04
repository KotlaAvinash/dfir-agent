from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Settings:
    workers: int
    tools: dict[str, Path]
    dissect_plugins_fast: list[str] = field(default_factory=list)
    sql_row_cap: int = 200
    tool_output_chars: int = 20000
    agent_max_steps: int = 60
    step_timeout_s: int = 7200
    cases_root: Path | None = None
    probe_timeout_s: int = 120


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
