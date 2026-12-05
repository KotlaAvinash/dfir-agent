"""Playbook loading (YAML: name, steps: [{id, parser, needs, tier, timeout_s}]).

``timeout_s`` is optional: absent -> the global ``settings.step_timeout_s``;
``null`` -> no timeout (e.g. hashing a multi-TB image); a number -> that many seconds.
``after`` is optional: step ids that must have finished (any status) first; ordering only.
``when`` is optional: an evidence item attribute; while it is falsy the step is skipped.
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
    when: str | None = None  # EvidenceItem attribute: the step is skipped while it is falsy
    # ordering only: scheduled once these steps have finished with ANY status (never skipped for it)
    after: list[str] = field(default_factory=list)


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


def _when(name: str, s: dict):
    v = s.get("when")
    if v is None:
        return None
    if not isinstance(v, str) or not v.isidentifier():
        raise ValueError(f"playbook {name}: step {s.get('id')} when must be an evidence item attribute name")
    return v


def _check_cycles(name: str, steps: list) -> None:
    edges = {s.id: [*s.needs, *s.after] for s in steps}
    state: dict[str, int] = {}

    def visit(n: str, path: list[str]) -> None:
        if state.get(n) == 2:
            return
        if state.get(n) == 1:
            raise ValueError(f"playbook {name}: dependency cycle {' -> '.join([*path, n])}")
        state[n] = 1
        for m in edges[n]:
            visit(m, [*path, n])
        state[n] = 2

    for sid in edges:
        visit(sid, [])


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
                    after=list(s.get("after") or []),
                    tier=s.get("tier", "fast"),
                    timeout_s=_timeout(name, s),
                    when=_when(name, s),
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
                for n in s.after:
                    if n not in ids:
                        raise ValueError(f"playbook {name}: step {s.id} is after unknown step {n}")
            _check_cycles(name, steps)
            return Playbook(name=data.get("name", name), steps=steps)
    raise FileNotFoundError(f"playbook not found: {name}")
