from __future__ import annotations

import json
import os

import anthropic

from .types import ModelError, ToolCall, ToolResult, ToolSpec, Turn

BETAS = ["server-side-fallback-2026-07-01"]
_STOP = {"end_turn": "end", "tool_use": "tool_use", "max_tokens": "max_tokens", "refusal": "refusal",
         "model_context_window_exceeded": "max_tokens"}
_MAX_PAUSES = 20


class AnthropicConversation:
    def __init__(self, model: "AnthropicModel", system: str, tools: list[ToolSpec]):
        self._m = model
        self._system = system
        self._tools = [{"name": t.name, "description": t.description,
                        "input_schema": t.input_schema} for t in tools]
        self.history: list[dict] = []  # append-only (thinking blocks must be preserved)

    def _create(self):
        m = self._m
        try:
            return m.client.beta.messages.create(
                model=m.model, max_tokens=m.max_tokens, system=self._system,
                tools=self._tools, messages=self.history,
                thinking={"type": "adaptive"}, output_config={"effort": m.effort},
                betas=BETAS, fallbacks="default")
        except anthropic.APIStatusError as e:
            raise ModelError(f"anthropic APIStatusError {e.status_code}: {e}") from e
        except anthropic.APIConnectionError as e:
            raise ModelError(f"anthropic {type(e).__name__}: {e}") from e
        except anthropic.AnthropicError as e:
            raise ModelError(f"anthropic {type(e).__name__}: {e}") from e

    def step(self, user_text: str | None = None,
             tool_results: list[ToolResult] | None = None) -> Turn:
        blocks: list[dict] = []
        for r in tool_results or []:
            blocks.append({"type": "tool_result", "tool_use_id": r.call_id,
                           "content": r.content, "is_error": r.is_error})
        if user_text is not None:
            blocks.append({"type": "text", "text": user_text})
        if blocks:
            self.history.append({"role": "user", "content": blocks})

        in_tok = out_tok = 0
        text_parts: list[str] = []
        for _ in range(_MAX_PAUSES):
            resp = self._create()
            usage = getattr(resp, "usage", None)
            in_tok += getattr(usage, "input_tokens", 0) or 0
            out_tok += getattr(usage, "output_tokens", 0) or 0
            self.history.append({"role": "assistant", "content": resp.content})
            if resp.stop_reason != "refusal":
                text_parts += [b.text for b in resp.content if b.type == "text"]
            if resp.stop_reason != "pause_turn":
                break
        else:
            raise ModelError("anthropic: too many consecutive pause_turn responses")

        stop = _STOP.get(resp.stop_reason)
        if stop is None:
            raise ModelError(f"anthropic: unexpected stop_reason {resp.stop_reason!r}")
        calls = []
        if stop != "refusal":
            for b in resp.content:
                if b.type == "tool_use":
                    args = b.input
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except ValueError:
                            args = {"_raw": args}
                    calls.append(ToolCall(b.id, b.name, args))
        return Turn("".join(text_parts), calls, stop,
                    {"input_tokens": in_tok, "output_tokens": out_tok})


class AnthropicModel:
    def __init__(self, model: str, effort: str = "high", max_tokens: int = 16000, client=None):
        self.model, self.effort, self.max_tokens = model, effort, max_tokens
        self.name = f"anthropic:{model}"
        self._client = client

    @property
    def client(self):
        if self._client is None:
            if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
                raise ModelError("anthropic: no credentials; set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN")
            self._client = anthropic.Anthropic(max_retries=3)
        return self._client

    def start(self, system: str, tools: list[ToolSpec]) -> AnthropicConversation:
        return AnthropicConversation(self, system, tools)
