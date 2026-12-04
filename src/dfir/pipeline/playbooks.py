"""Playbook loading (YAML: name, steps: [{id, parser, needs, tier, timeout_s}]).

``timeout_s`` is optional: absent -> the global ``settings.step_timeout_s``;
``null`` -> no timeout (e.g. hashing a multi-TB image); a number -> that many seconds.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

USE_SETTINGS = -1  # PlaybookStep.timeout_s marker: use settings.step_timeout_s
DEFAULT_DIR = Path(__file__).resolve().parent.parent / "playbooks"


@dataclass
class PlaybookStep:
    id: str
    parser: str
    needs: list[str] = field(default_factory=list)
    tier: str = "fast"
    timeout_s: int | float | None = USE_SETTINGS


@dataclass
class Playbook:
    name: str
    steps: list[PlaybookStep]


def _timeout(name: str, s: dict):
    if "timeout_s" not in s:
        return USE_SETTINGS
    v = s["timeout_s"]
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0:
        raise ValueError(f"playbook {name}: step {s.get('id')} timeout_s must be a positive number or null")
    return v


def load_playbook(name: str, dirs: list[Path] | None = None) -> Playbook:
    for d in dirs if dirs is not None else [DEFAULT_DIR]:
        path = Path(d) / f"{name}.yaml"
        if path.is_file():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            steps = [
                PlaybookStep(
                    id=s["id"],
                    parser=s["parser"],
                    needs=list(s.get("needs") or []),
                    tier=s.get("tier", "fast"),
                    timeout_s=_timeout(name, s),
                )
                for s in data.get("steps", [])
            ]
            ids = {s.id for s in steps}
            if len(ids) != len(steps):
                raise ValueError(f"playbook {name}: duplicate step id")
            for s in steps:
                for n in s.needs:
                    if n not in ids:
                        raise ValueError(f"playbook {name}: step {s.id} needs unknown step {n}")
            return Playbook(name=data.get("name", name), steps=steps)
    raise FileNotFoundError(f"playbook not found: {name}")
