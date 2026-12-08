from __future__ import annotations

import logging
import os
import re
from pathlib import Path

import yaml

from . import keystore
from .anthropic_backend import AnthropicModel
from .openai_backend import OpenAICompatModel
from .types import Exchange, ModelError, ToolResult, ToolSpec, Turn

log = logging.getLogger(__name__)

_VAR = re.compile(r"\$\{([^}]+)\}")


class _Missing(Exception):
    pass


def _resolve(entry: dict) -> dict:
    """Expand ${VAR} values and *_env keys from the environment; raise _Missing if unset. The API
    key (api_key_env) is resolved through keystore: that variable, else the stored key."""
    cfg: dict = {}
    for k, v in entry.items():
        if k == "api_key_env":
            val = keystore.get(str(entry.get("provider", "")), (v,))
            if not val:
                raise _Missing(f"env {v} not set and no stored key")
            cfg["api_key"] = val
        elif k.endswith("_env"):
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


_CONTEXT_KEYS = ("context_trigger_tokens", "context_keep_tool_uses", "context_clear_at_least_tokens")

DEFAULT_FACTORIES = {
    "anthropic": lambda cfg: AnthropicModel(cfg["model"], effort=cfg.get("effort", "high"),
                                            max_retries=cfg.get("max_retries", 5),
                                            **{k: cfg[k] for k in _CONTEXT_KEYS if k in cfg}),
    "openai_compat": lambda cfg: OpenAICompatModel(
        cfg["model"], base_url=cfg["base_url"], api_key=cfg["api_key"],
        tool_mode=cfg.get("tool_mode", "native"), max_retries=cfg.get("max_retries", 5)),
}


class FallbackConversation:
    """Binds to the first usable model on the first turn. After that, one non-retryable failure
    (the SDK has already retried) switches to the next configured model, replaying the neutral
    history; later failures propagate."""

    def __init__(self, role: str, entries: list[dict], factories: dict,
                 system: str, tools: list[ToolSpec], max_retries: int = 5,
                 model_defaults: dict | None = None):
        self.role, self._entries, self._factories = role, entries, factories
        self._system, self._tools, self._max_retries = system, tools, max_retries
        self._defaults = dict(model_defaults or {})
        self._bound = None
        self._index = -1
        self._switched = False
        self._exchanges: list[Exchange] = []
        self._notes: list[str] = []
        self.model_name: str | None = None

    def drain_notes(self) -> list[str]:
        notes, self._notes = self._notes, []
        return notes

    def _open(self, entry: dict):
        provider = entry.get("provider", "?")
        cfg = _resolve(entry)
        cfg.setdefault("max_retries", self._max_retries)
        for k, v in self._defaults.items():
            cfg.setdefault(k, v)
        factory = self._factories.get(provider)
        if factory is None:
            raise ModelError(f"unknown provider {provider!r}")
        model = factory(cfg)
        return model, model.start(self._system, self._tools)

    def _bind(self, idx: int, model, conv) -> None:
        self._bound, self._index = conv, idx
        self.model_name = getattr(model, "name", self._entries[idx].get("provider", "?"))

    def _record(self, user_text, tool_results, turn: Turn) -> Turn:
        self._exchanges.append(Exchange(user_text, tool_results, turn))
        return turn

    def step(self, user_text: str | None = None,
             tool_results: list[ToolResult] | None = None) -> Turn:
        if self._bound is not None:
            try:
                turn = self._bound.step(user_text=user_text, tool_results=tool_results)
            except ModelError as e:
                if self._switched:
                    raise
                return self._switch(e, user_text, tool_results)
            return self._record(user_text, tool_results, turn)
        errors: list[str] = []
        for idx, entry in enumerate(self._entries):
            provider = entry.get("provider", "?")
            try:
                model, conv = self._open(entry)
                turn = conv.step(user_text=user_text, tool_results=tool_results)
            except _Missing as e:
                errors.append(f"{provider}: skipped ({e})")
                continue
            except ModelError as e:
                errors.append(f"{provider}: {e}")
                continue
            self._bind(idx, model, conv)
            return self._record(user_text, tool_results, turn)
        raise ModelError(f"all providers failed for role {self.role!r}: " + "; ".join(errors))

    def _switch(self, cause: ModelError, user_text, tool_results) -> Turn:
        self._switched = True  # at most one switch per run, whether or not it succeeds
        old = self.model_name
        errors = [f"{old}: {cause}"]
        for idx in range(self._index + 1, len(self._entries)):
            entry = self._entries[idx]
            provider = entry.get("provider", "?")
            try:
                model, conv = self._open(entry)
                conv.seed(list(self._exchanges))
                turn = conv.step(user_text=user_text, tool_results=tool_results)
            except _Missing as e:
                errors.append(f"{provider}: skipped ({e})")
                continue
            except ModelError as e:
                errors.append(f"{provider}: {e}")
                break
            self._bind(idx, model, conv)
            same = old == self.model_name
            note = (f"model switched mid-run from {old} to {self.model_name} after: {cause}. "
                    + ("Same model id: history replayed with thinking blocks preserved." if same else
                       "History replayed from neutral transcript; thinking blocks dropped."))
            self._notes.append(note)
            log.warning(note)
            return self._record(user_text, tool_results, turn)
        raise ModelError(f"model failed mid-run and no fallback worked for role {self.role!r}: "
                         + "; ".join(errors)) from cause


class FallbackModel:
    def __init__(self, role: str, entries: list[dict], factories: dict, max_retries: int = 5,
                 model_defaults: dict | None = None):
        self.role, self._entries, self._factories = role, entries, factories
        self.max_retries = max_retries
        self.model_defaults = model_defaults
        self.name = f"fallback:{role}"

    def start(self, system: str, tools: list[ToolSpec]) -> FallbackConversation:
        return FallbackConversation(self.role, self._entries, self._factories, system, tools,
                                    self.max_retries, self.model_defaults)


class Router:
    def __init__(self, models_yaml: Path, factories: dict | None = None, max_retries: int = 5,
                 model_defaults: dict | None = None):
        data = yaml.safe_load(Path(models_yaml).read_text(encoding="utf-8")) or {}
        self.roles: dict[str, list[dict]] = data.get("roles", {})
        self.voters: list[dict] = data.get("voters") or []
        self.factories = dict(DEFAULT_FACTORIES) if factories is None else factories
        self.max_retries = max_retries
        self.model_defaults = model_defaults

    def for_role(self, role: str) -> FallbackModel:
        if role not in self.roles:
            raise ModelError(f"no models configured for role {role!r}")
        return FallbackModel(role, self.roles[role], self.factories, self.max_retries, self.model_defaults)

    def prices(self) -> dict[str, tuple[float, float]]:
        """(price_in, price_out) per 1M tokens for every role/voter entry that states both,
        keyed by the entry's literal model string."""
        out: dict[str, tuple[float, float]] = {}
        entries = [e for es in self.roles.values() for e in es] + list(self.voters)
        for e in entries:
            if e.get("price_in") is not None and e.get("price_out") is not None and e.get("model"):
                out[str(e["model"])] = (float(e["price_in"]), float(e["price_out"]))
        return out

    def voter_models(self, role: str) -> list[FallbackModel]:
        """One model per configured voter, each trying its own entry first (round-robin
        rotation of the fallback order); without a `voters:` list, just the role's model."""
        if not self.voters:
            return [self.for_role(role)]
        n = len(self.voters)
        return [FallbackModel(f"voter{i}", self.voters[i:] + self.voters[:i], self.factories,
                              self.max_retries, self.model_defaults) for i in range(n)]
