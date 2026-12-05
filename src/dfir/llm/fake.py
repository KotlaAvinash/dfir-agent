from __future__ import annotations

from .types import Exchange, ModelError, ToolResult, ToolSpec, Turn


class FakeConversation:
    def __init__(self, model: "FakeModel"):
        self._m = model

    def seed(self, exchanges: list[Exchange]) -> None:
        self._m.seeded.append(list(exchanges))

    def step(self, user_text: str | None = None,
             tool_results: list[ToolResult] | None = None) -> Turn:
        m = self._m
        m.calls.append({"user_text": user_text, "tool_results": tool_results})
        if not m.script:
            raise ModelError("FakeModel script exhausted")
        item = m.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class FakeModel:
    """Scripted model: items are Turn objects or Exception instances (raised when reached)."""
    name = "fake"

    def __init__(self, script: list):
        self.script = list(script)
        self.calls: list[dict] = []
        self.seeded: list[list[Exchange]] = []
        self.system: str | None = None
        self.tools: list[ToolSpec] = []

    def start(self, system: str, tools: list[ToolSpec]) -> FakeConversation:
        self.system, self.tools = system, tools
        return FakeConversation(self)
