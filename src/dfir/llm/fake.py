from __future__ import annotations

from dataclasses import dataclass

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


@dataclass
class FunctionState:
    """What a FunctionModel callback sees on each step."""
    system: str
    tools: list[ToolSpec]
    user_text: str | None
    tool_results: list[ToolResult] | None
    history: list[Turn]  # Turns this conversation returned before this step
    step: int  # 1-based


class FunctionConversation:
    def __init__(self, model: "FunctionModel", system: str, tools: list[ToolSpec]):
        self._m = model
        self.system, self.tools = system, tools
        self.history: list[Turn] = []
        self.calls: list[dict] = []
        self.seeded: list[list[Exchange]] = []

    def seed(self, exchanges: list[Exchange]) -> None:
        self.seeded.append(list(exchanges))

    def step(self, user_text: str | None = None,
             tool_results: list[ToolResult] | None = None) -> Turn:
        self.calls.append({"user_text": user_text, "tool_results": tool_results})
        state = FunctionState(self.system, self.tools, user_text, tool_results,
                              list(self.history), len(self.calls))
        out = self._m.fn(state)
        if isinstance(out, BaseException):
            raise out
        self.history.append(out)
        return out


class FunctionModel:
    """Model driven by a callback ``fn(FunctionState) -> Turn`` (or an exception to raise).
    Every started conversation is kept in ``conversations`` for assertions."""

    def __init__(self, fn, name: str = "fake-fn"):
        self.fn, self.name = fn, name
        self.conversations: list[FunctionConversation] = []

    def start(self, system: str, tools: list[ToolSpec]) -> FunctionConversation:
        conv = FunctionConversation(self, system, tools)
        self.conversations.append(conv)
        return conv
