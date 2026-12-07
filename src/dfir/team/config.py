from __future__ import annotations

from dataclasses import dataclass, field, fields
from pathlib import Path

from ..settings import Settings

DEFAULT_STEPS = {
    "lead": 40, "evidence_officer": 15, "examiner": 10, "specialist": 30, "researcher": 15,
    "malware_analyst": 20, "correlation_analyst": 25, "reviewer": 12, "quality_auditor": 12,
    "report_writer": 10,
}
_INT_KEYS = ("max_rounds", "max_debate_rounds", "votes", "max_agents_parallel", "token_limit",
             "max_witnesses")


@dataclass
class TeamSettings:
    max_rounds: int = 3
    max_debate_rounds: int = 2
    votes: int = 3
    max_agents_parallel: int = 1
    cost_limit_usd: float = 25.0
    token_limit: int = 5_000_000
    research_policy: str = "A"
    max_witnesses: int = 2
    steps: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_STEPS))
    skills_dir: Path | None = None

    @classmethod
    def from_settings(cls, s: Settings) -> "TeamSettings":
        raw = dict(s.team or {})
        known = {f.name for f in fields(cls)}
        unknown = sorted(set(raw) - known)
        if unknown:
            raise ValueError(f"settings: unknown team key(s): {', '.join(unknown)}")
        steps = dict(DEFAULT_STEPS)
        for role, n in (raw.pop("steps", None) or {}).items():
            steps[str(role)] = _pos_int(f"team.steps.{role}", n)
        for k in _INT_KEYS:
            if k in raw:
                raw[k] = _pos_int(f"team.{k}", raw[k])
        if raw.get("votes", 3) < 3:  # a majority of independent votes needs at least three
            raise ValueError(f"settings: team.votes must be an integer >= 3, not {raw['votes']!r}")
        if "cost_limit_usd" in raw:
            v = raw["cost_limit_usd"]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0:
                raise ValueError(f"settings: team.cost_limit_usd must be a number > 0, not {v!r}")
            raw["cost_limit_usd"] = float(v)
        if raw.get("research_policy", "A") not in ("A", "B", "C"):
            raise ValueError(
                f"settings: team.research_policy must be A, B or C, not {raw['research_policy']!r}")
        if raw.get("skills_dir"):
            raw["skills_dir"] = Path(str(raw["skills_dir"])).expanduser()
        else:
            raw.pop("skills_dir", None)
        return cls(steps=steps, **raw)

    def steps_for(self, role_name: str) -> int:
        if role_name.startswith("specialist-"):
            role_name = "specialist"
        return self.steps[role_name]


def _pos_int(name: str, v) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < 1:
        raise ValueError(f"settings: {name} must be an integer >= 1, not {v!r}")
    return v
