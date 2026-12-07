"""Playbook loading (YAML: name, steps: [{id, parser, needs, timeout_s}]).

``timeout_s`` is optional: absent -> the global ``settings.step_timeout_s``;
``null`` -> no timeout (e.g. hashing a multi-TB image); a number -> that many seconds.
``after`` is optional: step ids that must have finished (any status) first; ordering only.
``when`` is optional: an evidence item attribute; while it is falsy the step is skipped.
``expand`` is optional: the name of a settings mapping of group name -> list (e.g.
``dissect_plugin_groups``). The step is replaced by one step per group, id ``expand_id`` with
``{group}`` filled in (default ``<id>_{group}``), same parser, needs, after, timeout and
when, and ``params = {"group": <name>, "plugins": <list>}``. A ``needs`` or ``after`` naming the
original id resolves to all of the group steps.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from dfir.settings import Settings, check_plugin_groups

USE_SETTINGS = -1  # PlaybookStep.timeout_s marker: use settings.step_timeout_s
DEFAULT_DIR = Path(__file__).resolve().parent.parent / "playbooks"


@dataclass
class PlaybookStep:
    id: str
    parser: str
    needs: list[str] = field(default_factory=list)
    timeout_s: int | float | None = USE_SETTINGS
    when: str | None = None  # EvidenceItem attribute: the step is skipped while it is falsy
    # ordering only: scheduled once these steps have finished with ANY status (never skipped for it)
    after: list[str] = field(default_factory=list)
    params: dict = field(default_factory=dict)  # handed to the parser as StepContext.params
    expanded_from: str | None = None  # id of the `expand` step this group step came from


@dataclass
class Playbook:
    name: str
    steps: list[PlaybookStep]
    # original id of each `expand` step -> its group step ids (old cases may hold the original)
    expanded: dict[str, list[str]] = field(default_factory=dict)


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


def _groups(name: str, s: dict, settings) -> dict[str, list[str]]:
    setting = s["expand"]
    groups = getattr(settings, setting, None) if isinstance(setting, str) else None
    if groups is None:
        raise ValueError(f"playbook {name}: step {s.get('id')} expand must name a settings group mapping, "
                         f"not {setting!r}")
    return check_plugin_groups(groups, setting)


def _check_group_ids(name: str, steps: list[PlaybookStep]) -> None:
    """A group step id that is also another step's id (e.g. group ``evtx_extract`` gives
    ``dissect_evtx_extract``): raise naming the group, so the user knows what to rename."""
    seen: dict[str, int] = {}
    for st in steps:
        seen[st.id] = seen.get(st.id, 0) + 1
    for st in steps:
        if st.expanded_from and seen[st.id] > 1:
            raise ValueError(
                f"playbook {name}: duplicate step id {st.id}: plugin group {st.params.get('group')!r} of "
                f"step {st.expanded_from} gives step id {st.id}, which the playbook already uses; "
                f"rename the group")


def check_playbooks(settings, dirs: list[Path] | None = None) -> None:
    """Load every playbook in ``dirs`` (default: the built-in ones) with ``settings``: a settings
    value that breaks one (a plugin group whose step id collides) fails here, at startup."""
    for d in dirs if dirs is not None else [DEFAULT_DIR]:
        for path in sorted(Path(d).glob("*.yaml")):
            load_playbook(path.stem, dirs=[d], settings=settings)


def _expand(name: str, raw: list[dict], settings) -> tuple[list[PlaybookStep], dict[str, list[str]]]:
    """Build the steps; an ``expand`` step becomes one step per settings group and every
    ``needs`` / ``after`` naming it is rewritten to all of them. Also returns original id -> group ids."""
    steps: list[PlaybookStep] = []
    aliases: dict[str, list[str]] = {}
    for s in raw:
        base = dict(id=s["id"], parser=s["parser"], needs=list(s.get("needs") or []),
                    after=list(s.get("after") or []),
                    timeout_s=_timeout(name, s), when=_when(name, s))
        if "expand" not in s:
            steps.append(PlaybookStep(**base))
            continue
        pattern = str(s.get("expand_id") or f"{s['id']}_{{group}}")
        if "{group}" not in pattern:
            raise ValueError(f"playbook {name}: step {s['id']} expand_id must contain {{group}}")
        ids = []
        for group, plugins in _groups(name, s, settings).items():
            sid = pattern.replace("{group}", group)
            ids.append(sid)
            steps.append(PlaybookStep(**{**base, "id": sid, "needs": list(base["needs"]),
                                         "after": list(base["after"])},
                                      params={"group": group, "plugins": list(plugins)},
                                      expanded_from=s["id"]))
        aliases[s["id"]] = ids
    _check_group_ids(name, steps)
    if aliases:
        def resolve(refs: list[str]) -> list[str]:
            return list(dict.fromkeys(r for ref in refs for r in aliases.get(ref, [ref])))
        for st in steps:
            st.needs, st.after = resolve(st.needs), resolve(st.after)
    return steps, aliases


def load_playbook(name: str, dirs: list[Path] | None = None, settings=None) -> Playbook:
    """Load a playbook; ``expand`` steps take their groups from ``settings`` (None: the defaults)."""
    if settings is None:
        settings = Settings(workers=1, tools={})
    for d in dirs if dirs is not None else [DEFAULT_DIR]:
        path = Path(d) / f"{name}.yaml"
        if path.is_file():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            steps, expanded = _expand(name, data.get("steps", []), settings)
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
            return Playbook(name=data.get("name", name), steps=steps, expanded=expanded)
    raise FileNotFoundError(f"playbook not found: {name}")
