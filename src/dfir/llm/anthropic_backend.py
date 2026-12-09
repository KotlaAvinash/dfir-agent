from __future__ import annotations

import json

import anthropic

from . import keystore
from .types import Exchange, ModelError, ToolCall, ToolResult, ToolSpec, Turn

BETAS = ["server-side-fallback-2026-07-01", "context-management-2025-06-27"]
CACHE_CONTROL = {"type": "ephemeral"}


def context_management(trigger_tokens: int, keep_tool_uses: int, clear_at_least_tokens: int) -> dict:
    """clear_tool_uses_20250919 edit (shapes per anthropic.types.beta.BetaClearToolUses20250919EditParam).
    A high trigger plus clear_at_least means clears are rare and large, so the cached prefix is
    invalidated seldom and each invalidation frees a lot."""
    return {"edits": [{
        "type": "clear_tool_uses_20250919",
        "trigger": {"type": "input_tokens", "value": int(trigger_tokens)},
        "keep": {"type": "tool_uses", "value": int(keep_tool_uses)},
        "clear_at_least": {"type": "input_tokens", "value": int(clear_at_least_tokens)}}]}


NOT_EXECUTED = "Tool call not executed: the response was cut off or refused."
_STOP = {"end_turn": "end", "tool_use": "tool_use", "max_tokens": "max_tokens", "refusal": "refusal",
         "model_context_window_exceeded": "max_tokens"}
_MAX_PAUSES = 20


class AnthropicConversation:
    def __init__(self, model: "AnthropicModel", system: str, tools: list[ToolSpec]):
        self._m = model
        self._system = system
        # built once per run with sorted keys so the cached prefix is byte-stable
        self._tools = [{"name": t.name, "description": t.description,
                        "input_schema": json.loads(json.dumps(t.input_schema, sort_keys=True))}
                       for t in tools]
        self.history: list[dict] = []  # append-only (thinking blocks must be preserved)

    def _create(self):
        m = self._m
        try:
            return m.client.beta.messages.create(
                model=m.model, max_tokens=m.max_tokens, system=self._system,
                tools=self._tools, messages=self.history,
                thinking={"type": "adaptive"}, output_config={"effort": m.effort},
                betas=BETAS, fallbacks="default", cache_control=CACHE_CONTROL,
                context_management=m.context_management)
        except anthropic.APIStatusError as e:
            raise ModelError(f"anthropic APIStatusError {e.status_code}: {e}") from e
        except anthropic.APIConnectionError as e:
            raise ModelError(f"anthropic {type(e).__name__}: {e}") from e
        except anthropic.AnthropicError as e:
            raise ModelError(f"anthropic {type(e).__name__}: {e}") from e

    def seed(self, exchanges: list[Exchange]) -> None:
        """Rebuild history from neutral exchanges (no thinking blocks; tool_use/text only)."""
        for ex in exchanges:
            self._append_user(ex.user_text, ex.tool_results)
            raw = ex.turn.raw
            if raw and raw.get("model") == self._m.model and raw.get("messages"):
                # same model id: keep the original blocks (thinking included)
                for content in raw["messages"]:
                    self.history.append({"role": "assistant", "content": content})
                continue
            content: list[dict] = []
            if ex.turn.text:
                content.append({"type": "text", "text": ex.turn.text})
            for c in ex.turn.tool_calls:
                content.append({"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments})
            if not content:  # the API rejects empty text blocks; use a placeholder
                content = [{"type": "text", "text": "(no output)"}]
            self.history.append({"role": "assistant", "content": content})

    def _unanswered_tool_ids(self) -> list[str]:
        if not self.history or self.history[-1]["role"] != "assistant":
            return []
        content = self.history[-1]["content"]
        return [(b["id"] if isinstance(b, dict) else b.id) for b in content
                if (b["type"] if isinstance(b, dict) else b.type) == "tool_use"]

    def _append_user(self, user_text, tool_results) -> None:
        blocks: list[dict] = []
        answered = {r.call_id for r in tool_results or []}
        # tool_use blocks the loop never executed (max_tokens/refusal) still need a result
        for tid in self._unanswered_tool_ids():
            if tid not in answered:
                blocks.append({"type": "tool_result", "tool_use_id": tid,
                               "content": NOT_EXECUTED, "is_error": True})
        for r in tool_results or []:
            blocks.append({"type": "tool_result", "tool_use_id": r.call_id,
                           "content": r.content, "is_error": r.is_error})
        if user_text is not None:
            blocks.append({"type": "text", "text": user_text})
        if blocks:
            self.history.append({"role": "user", "content": blocks})

    def step(self, user_text: str | None = None,
             tool_results: list[ToolResult] | None = None) -> Turn:
        self._append_user(user_text, tool_results)
        start = len(self.history)
        in_tok = out_tok = cache_read = cache_create = 0
        text_parts: list[str] = []
        for _ in range(_MAX_PAUSES):
            resp = self._create()
            usage = getattr(resp, "usage", None)
            in_tok += getattr(usage, "input_tokens", 0) or 0
            out_tok += getattr(usage, "output_tokens", 0) or 0
            cache_read += getattr(usage, "cache_read_input_tokens", 0) or 0
            cache_create += getattr(usage, "cache_creation_input_tokens", 0) or 0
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
        if stop == "tool_use":
            for b in resp.content:
                if b.type == "tool_use":
                    args = b.input
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except ValueError:
                            args = {"_raw": args}
                    calls.append(ToolCall(b.id, b.name, args))
        raw = {"model": self._m.model,
               "messages": [m["content"] for m in self.history[start:] if m["role"] == "assistant"]}
        return Turn("".join(text_parts), calls, stop,
                    {"input_tokens": in_tok, "output_tokens": out_tok,
                     "cache_read_input_tokens": cache_read,
                     "cache_creation_input_tokens": cache_create}, raw)


class AnthropicModel:
    def __init__(self, model: str, effort: str = "high", max_tokens: int = 16000, client=None,
                 max_retries: int = 5, context_trigger_tokens: int = 600000,
                 context_keep_tool_uses: int = 10, context_clear_at_least_tokens: int = 100000):
        self.model, self.effort, self.max_tokens = model, effort, max_tokens
        self.context_management = context_management(
            context_trigger_tokens, context_keep_tool_uses, context_clear_at_least_tokens)
        self.max_retries = max_retries
        self.name = f"anthropic:{model}"
        self._client = client

    @property
    def client(self):
        if self._client is None:
            cred = keystore.resolve("anthropic")
            if cred is None:
                raise ModelError("anthropic: no credentials; run `dfir keys set anthropic` or set "
                                 "ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN")
            # the key goes straight to the client: never into os.environ, a log or this object
            if cred.kind == "auth_token":
                self._client = anthropic.Anthropic(auth_token=cred.value, api_key=None,
                                                   max_retries=self.max_retries)
            else:
                self._client = anthropic.Anthropic(api_key=cred.value, max_retries=self.max_retries)
        return self._client

    def start(self, system: str, tools: list[ToolSpec]) -> AnthropicConversation:
        return AnthropicConversation(self, system, tools)
