from __future__ import annotations

import threading

from ..llm.types import ChatModel, Exchange, ToolResult, ToolSpec, Turn

_INPUT_KEYS = ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")


class Budget:
    """Token and cost accounting shared by every agent of a team run (thread-safe)."""

    def __init__(self, token_limit: int, cost_limit_usd: float, prices: dict):
        self.token_limit, self.cost_limit_usd = token_limit, cost_limit_usd
        self._prices = dict(prices)
        self._lock = threading.Lock()
        self._inst: dict[str, dict] = {}

    def add(self, instance: str, model_name: str, usage: dict) -> None:
        usage = usage or {}
        in_tok = sum(int(usage.get(k) or 0) for k in _INPUT_KEYS)
        out_tok = int(usage.get("output_tokens") or 0)
        price = self._prices.get(model_name)
        if price is None and ":" in model_name:  # backend names look like "anthropic:<model>"
            price = self._prices.get(model_name.split(":", 1)[1])
        usd = (in_tok * price[0] + out_tok * price[1]) / 1_000_000 if price else 0.0
        with self._lock:
            rec = self._inst.setdefault(instance, {"tokens": 0, "usd": 0.0, "priced": False})
            rec["tokens"] += in_tok + out_tok
            rec["usd"] += usd
            rec["priced"] = rec["priced"] or price is not None

    def totals(self) -> dict:
        with self._lock:
            recs = list(self._inst.values())
        return {"tokens": sum(r["tokens"] for r in recs), "usd": sum(r["usd"] for r in recs),
                "priced": any(r["priced"] for r in recs)}

    def per_instance(self) -> dict[str, dict]:
        with self._lock:
            return {k: dict(v) for k, v in self._inst.items()}

    def exhausted(self) -> bool:
        t = self.totals()
        return t["tokens"] >= self.token_limit or (t["priced"] and t["usd"] >= self.cost_limit_usd)


class MeteredConversation:
    def __init__(self, inner, model_name: str, budget: Budget, instance: str):
        self._inner, self._name = inner, model_name
        self._budget, self._instance = budget, instance

    @property
    def model_name(self) -> str | None:
        return getattr(self._inner, "model_name", None)

    def seed(self, exchanges: list[Exchange]) -> None:
        self._inner.seed(exchanges)

    def drain_notes(self) -> list[str]:
        drain = getattr(self._inner, "drain_notes", None)
        return drain() if drain else []

    def step(self, user_text: str | None = None,
             tool_results: list[ToolResult] | None = None) -> Turn:
        turn = self._inner.step(user_text=user_text, tool_results=tool_results)
        self._budget.add(self._instance, self.model_name or self._name, turn.usage)
        return turn


class MeteredModel:
    """ChatModel wrapper that charges every step's usage to a Budget under `instance`."""

    def __init__(self, model: ChatModel, budget: Budget, instance: str):
        self._model, self._budget, self._instance = model, budget, instance
        self.name = model.name

    def start(self, system: str, tools: list[ToolSpec]) -> MeteredConversation:
        return MeteredConversation(self._model.start(system, tools), self._model.name,
                                   self._budget, self._instance)
