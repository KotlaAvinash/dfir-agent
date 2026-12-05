"""Skill library: analysis playbooks (SKILL.md with YAML frontmatter) for team roles."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

import yaml

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
MAX_BYTES = 65536
_LIST_KEYS = ("roles", "families", "mitre")


@dataclass
class Skill:
    name: str
    description: str
    roles: list[str]
    families: list[str]
    mitre: list[str]
    body: str
    source: str


def _parse(raw: bytes, folder: str, source: str) -> Skill:
    """Parse one SKILL.md; raise ValueError with a short reason when invalid."""
    if len(raw) > MAX_BYTES:
        raise ValueError(f"file larger than {MAX_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("not valid UTF-8") from exc
    text = text.lstrip("﻿").replace("\r\n", "\n")
    if not text.startswith("---\n"):
        raise ValueError("missing frontmatter")
    end = text.find("\n---\n", 3)
    if end < 0:
        if text.endswith("\n---"):
            end = len(text) - 4
        else:
            raise ValueError("unterminated frontmatter")
    try:
        meta = yaml.safe_load(text[4:end] + "\n")
    except yaml.YAMLError as exc:
        raise ValueError("invalid frontmatter YAML") from exc
    if not isinstance(meta, dict):
        raise ValueError("frontmatter is not a mapping")
    name = meta.get("name")
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ValueError("invalid or missing name")
    if name != folder:
        raise ValueError(f"name {name!r} does not match folder")
    desc = meta.get("description")
    if not isinstance(desc, str) or not desc.strip():
        raise ValueError("missing description")
    lists: dict[str, list[str]] = {}
    for key in _LIST_KEYS:
        val = meta.get(key, [])
        if val is None:
            val = []
        if not isinstance(val, list) or not all(isinstance(v, str) for v in val):
            raise ValueError(f"{key} must be a list of strings")
        lists[key] = list(val)
    body = text[end + 5:] if end + 5 <= len(text) else ""
    return Skill(name, desc.strip(), lists["roles"], lists["families"], lists["mitre"],
                 body.strip("\n") + "\n", source)


@dataclass
class SkillLibrary:
    skills: dict[str, Skill] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, user_dir: Path | None = None) -> "SkillLibrary":
        lib = cls()
        for entry in sorted(resources.files("dfir.skills").iterdir(), key=lambda e: e.name):
            if not entry.is_dir() or entry.name == "__pycache__":
                continue
            md = entry.joinpath("SKILL.md")
            if not md.is_file():
                lib.problems.append(f"builtin/{entry.name}: SKILL.md missing")
                continue
            lib._add(md.read_bytes(), entry.name, "builtin", f"builtin/{entry.name}")
        if user_dir is not None and Path(user_dir).is_dir():
            for d in sorted(Path(user_dir).iterdir(), key=lambda p: p.name):
                md = d / "SKILL.md"
                if d.is_dir() and md.is_file():
                    lib._add(md.read_bytes(), d.name, "user", f"user/{d.name}")
        return lib

    def _add(self, raw: bytes, folder: str, source: str, label: str) -> None:
        try:
            skill = _parse(raw, folder, source)
        except ValueError as exc:
            self.problems.append(f"{label}: {exc}")
            return
        self.skills[skill.name] = skill

    def get(self, name: str) -> Skill | None:
        return self.skills.get(name)

    def names(self) -> list[str]:
        return sorted(self.skills)

    def for_role(self, role: str, family: str | None = None) -> list[Skill]:
        base = role.split("-", 1)[0]
        out = []
        for name in self.names():
            s = self.skills[name]
            if s.roles and role not in s.roles and base not in s.roles:
                continue
            if s.families and family not in s.families:
                continue
            out.append(s)
        return out

    def catalog(self, role: str, family: str | None = None) -> str:
        found = self.for_role(role, family)
        if not found:
            return "(no skills)"
        return "\n".join(f"- {s.name}: {s.description}" for s in found)
