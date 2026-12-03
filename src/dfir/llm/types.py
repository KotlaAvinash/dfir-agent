from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass
class ToolResult:
    call_id: str
    content: str
    is_error: bool = False


@dataclass
class Turn:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop: str = "end"  # "end" | "tool_use" | "max_tokens" | "refusal"
    usage: dict = field(default_factory=dict)


class ModelError(Exception):
    """A model call failed after the SDK's own retries."""


class Conversation(Protocol):
    def step(self, user_text: str | None = None,
             tool_results: list[ToolResult] | None = None) -> Turn: ...


class ChatModel(Protocol):
    name: str

    def start(self, system: str, tools: list[ToolSpec]) -> Conversation: ...
