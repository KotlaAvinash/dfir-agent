from __future__ import annotations

import os
import re
from pathlib import Path

import yaml

from .anthropic_backend import AnthropicModel
from .openai_backend import OpenAICompatModel
from .types import ModelError, ToolResult, ToolSpec, Turn

_VAR = re.compile(r"\$\{([^}]+)\}")


class _Missing(Exception):
    pass


def _resolve(entry: dict) -> dict:
    """Expand ${VAR} values and *_env keys from the environment; raise _Missing if unset."""
    cfg: dict = {}
    for k, v in entry.items():
        if k.endswith("_env"):
            val = os.environ.get(v)
            if not val:
                raise _Missing(f"env {v} not set")
            cfg[k[:-4]] = val
        elif isinstance(v, str) and "${" in v:
            def sub(m):
                val = os.environ.get(m.group(1))
                if not val:
                    raise _Missing(f"env {m.group(1)} not set")
                return val
            cfg[k] = _VAR.sub(sub, v)
        else:
            cfg[k] = v
    return cfg


DEFAULT_FACTORIES = {
    "anthropic": lambda cfg: AnthropicModel(cfg["model"], effort=cfg.get("effort", "high")),
    "openai_compat": lambda cfg: OpenAICompatModel(
        cfg["model"], base_url=cfg["base_url"], api_key=cfg["api_key"],
        tool_mode=cfg.get("tool_mode", "native")),
}


class FallbackConversation:
    def __init__(self, role: str, entries: list[dict], factories: dict,
                 system: str, tools: list[ToolSpec]):
        self.role, self._entries, self._factories = role, entries, factories
        self._system, self._tools = system, tools
        self._bound = None
        self.model_name: str | None = None

    def step(self, user_text: str | None = None,
             tool_results: list[ToolResult] | None = None) -> Turn:
        if self._bound is not None:
            return self._bound.step(user_text=user_text, tool_results=tool_results)
        errors: list[str] = []
        for entry in self._entries:
            provider = entry.get("provider", "?")
            try:
                cfg = _resolve(entry)
                factory = self._factories.get(provider)
                if factory is None:
                    raise ModelError(f"unknown provider {provider!r}")
                model = factory(cfg)
                conv = model.start(self._system, self._tools)
                turn = conv.step(user_text=user_text, tool_results=tool_results)
            except _Missing as e:
                errors.append(f"{provider}: skipped ({e})")
                continue
            except ModelError as e:
                errors.append(f"{provider}: {e}")
                continue
            except Exception as e:  # construction/credential failures
                errors.append(f"{provider}: {type(e).__name__}: {e}")
                continue
            self._bound = conv
            self.model_name = getattr(model, "name", provider)
            return turn
        raise ModelError(f"all providers failed for role {self.role!r}: " + "; ".join(errors))


class FallbackModel:
    def __init__(self, role: str, entries: list[dict], factories: dict):
        self.role, self._entries, self._factories = role, entries, factories
        self.name = f"fallback:{role}"

    def start(self, system: str, tools: list[ToolSpec]) -> FallbackConversation:
        return FallbackConversation(self.role, self._entries, self._factories, system, tools)


class Router:
    def __init__(self, models_yaml: Path, factories: dict | None = None):
        data = yaml.safe_load(Path(models_yaml).read_text(encoding="utf-8")) or {}
        self.roles: dict[str, list[dict]] = data.get("roles", {})
        self.factories = dict(DEFAULT_FACTORIES) if factories is None else factories

    def for_role(self, role: str) -> FallbackModel:
        if role not in self.roles:
            raise ModelError(f"no models configured for role {role!r}")
        return FallbackModel(role, self.roles[role], self.factories)
