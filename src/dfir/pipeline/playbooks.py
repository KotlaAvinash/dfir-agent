"""Playbook loading (YAML: name, steps: [{id, parser, needs, tier}])."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "playbooks"


@dataclass
class PlaybookStep:
    id: str
    parser: str
    needs: list[str] = field(default_factory=list)
    tier: str = "fast"


@dataclass
class Playbook:
    name: str
    steps: list[PlaybookStep]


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
