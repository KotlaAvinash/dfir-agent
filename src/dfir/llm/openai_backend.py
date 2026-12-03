from __future__ import annotations

import json
import re

import openai

from .types import ModelError, ToolCall, ToolResult, ToolSpec, Turn

_STOP = {"tool_calls": "tool_use", "stop": "end", "length": "max_tokens",
         "content_filter": "refusal", "function_call": "tool_use"}
_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S | re.I)

JSON_INSTRUCTIONS = (
    "\n\nYou can call these tools:\n{tools}\n\n"
    "Reply ONLY with a fenced json block. To call tools: "
    '```json\n{{"tool_calls":[{{"name":"<tool>","arguments":{{...}}}}]}}\n``` '
    'When finished: ```json\n{{"final":"<answer>"}}\n```'
)


def _parse_args(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        val = json.loads(raw or "{}")
    except (ValueError, TypeError):
        return {"_raw": raw}
    return val if isinstance(val, dict) else {"_raw": raw}


class OpenAIConversation:
    def __init__(self, model: "OpenAICompatModel", system: str, tools: list[ToolSpec]):
        self._m = model
        self._tools = tools
        if model.tool_mode == "json":
            listing = "\n".join(json.dumps({"name": t.name, "description": t.description,
                                            "parameters": t.input_schema}) for t in tools)
            system = system + JSON_INSTRUCTIONS.format(tools=listing)
        self.history: list[dict] = [{"role": "system", "content": system}]

    def _create(self):
        m = self._m
        kwargs = dict(model=m.model, messages=self.history, max_tokens=m.max_tokens)
        if m.tool_mode == "native" and self._tools:
            kwargs["tools"] = [{"type": "function", "function": {
                "name": t.name, "description": t.description, "parameters": t.input_schema}}
                for t in self._tools]
        try:
            return m.client.chat.completions.create(**kwargs)
        except openai.APIStatusError as e:
            raise ModelError(f"openai APIStatusError {e.status_code}: {e}") from e
        except openai.APIConnectionError as e:
            raise ModelError(f"openai {type(e).__name__}: {e}") from e
        except openai.OpenAIError as e:
            raise ModelError(f"openai {type(e).__name__}: {e}") from e

    def step(self, user_text: str | None = None,
             tool_results: list[ToolResult] | None = None) -> Turn:
        native = self._m.tool_mode == "native"
        if tool_results:
            if native:
                for r in tool_results:
                    self.history.append({"role": "tool", "tool_call_id": r.call_id,
                                         "content": ("ERROR: " + r.content) if r.is_error else r.content})
            else:
                body = "\n".join(
                    f"[{r.call_id}]{' ERROR' if r.is_error else ''}: {r.content}"
                    for r in tool_results)
                self.history.append({"role": "user", "content": "Tool results:\n" + body})
        if user_text is not None:
            self.history.append({"role": "user", "content": user_text})

        resp = self._create()
        choice = resp.choices[0]
        msg = choice.message
        content = msg.content or ""
        usage = getattr(resp, "usage", None)
        u = {"input_tokens": getattr(usage, "prompt_tokens", 0) or 0,
             "output_tokens": getattr(usage, "completion_tokens", 0) or 0}
        stop = _STOP.get(choice.finish_reason, "end")

        raw_calls = getattr(msg, "tool_calls", None) or []
        if native:
            asst: dict = {"role": "assistant", "content": content}
            calls = []
            if raw_calls:
                asst["tool_calls"] = [{"id": c.id, "type": "function", "function": {
                    "name": c.function.name, "arguments": c.function.arguments}}
                    for c in raw_calls]
                calls = [ToolCall(c.id, c.function.name, _parse_args(c.function.arguments))
                         for c in raw_calls]
                if stop == "end":
                    stop = "tool_use"
            self.history.append(asst)
            return Turn(content, calls, stop, u)

        self.history.append({"role": "assistant", "content": content})
        if stop != "end":
            return Turn(content, [], stop, u)
        return self._parse_json_mode(content, u)

    def _parse_json_mode(self, raw: str, usage: dict) -> Turn:
        m = _FENCE.search(raw)
        candidate = (m.group(1) if m else raw).strip()
        try:
            obj = json.loads(candidate)
        except ValueError:
            return Turn(raw, [], "end", usage)
        if not isinstance(obj, dict):
            return Turn(raw, [], "end", usage)
        if isinstance(obj.get("tool_calls"), list) and obj["tool_calls"]:
            calls = []
            for i, c in enumerate(obj["tool_calls"]):
                if not isinstance(c, dict):
                    continue
                args = c.get("arguments", {})
                calls.append(ToolCall(f"call_{len(self.history)}_{i}", str(c.get("name", "")),
                                      args if isinstance(args, dict) else {"_raw": args}))
            if calls:
                return Turn("", calls, "tool_use", usage)
        if "final" in obj:
            return Turn(str(obj["final"]), [], "end", usage)
        return Turn(raw, [], "end", usage)


class OpenAICompatModel:
    def __init__(self, model: str, base_url: str, api_key: str, tool_mode: str = "native",
                 max_tokens: int = 16000, client=None):
        if tool_mode not in ("native", "json"):
            raise ValueError(f"tool_mode must be native|json, got {tool_mode!r}")
        self.model, self.base_url, self.tool_mode, self.max_tokens = model, base_url, tool_mode, max_tokens
        self.api_key = api_key
        self.name = f"openai_compat:{model}"
        self._client = client

    @property
    def client(self):
        if self._client is None:
            self._client = openai.OpenAI(base_url=self.base_url, api_key=self.api_key, max_retries=3)
        return self._client

    def start(self, system: str, tools: list[ToolSpec]) -> OpenAIConversation:
        return OpenAIConversation(self, system, tools)
