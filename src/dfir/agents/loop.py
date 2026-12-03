from __future__ import annotations

import json
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path

from ..llm.types import ChatModel, ModelError, ToolCall, ToolResult, Turn
from .tools import ToolBox

WRAPUP_TEXT = "Step budget reached. Record any remaining findings now, then give your final summary."
CONTINUE_TEXT = "Continue."
WRAPUP_EXTRA_STEPS = 3


@dataclass
class AgentResult:
    status: str  # "done" | "max_steps" | "model_error" | "refusal"
    final_text: str
    steps: int
    error: str = ""


def _run_tool(toolbox: ToolBox, call: ToolCall) -> ToolResult:
    try:
        return toolbox.call(call)
    except Exception as e:  # ToolBox.call should never raise; guard anyway
        return ToolResult(call.id, f"tool error: {type(e).__name__}: {e}", True)


def run_agent(model: ChatModel, system: str, task: str, toolbox: ToolBox, max_steps: int,
              transcript: Path) -> AgentResult:
    transcript = Path(transcript)
    transcript.parent.mkdir(parents=True, exist_ok=True)
    with open(transcript, "a", encoding="utf-8", newline="\n") as out:
        def log(step: int, direction: str, text: str = "", tool_calls=None, tool_results=None,
                usage=None, **extra) -> None:
            rec = {"step": step, "direction": direction, "text": text,
                   "tool_calls": [{"id": c.id, "name": c.name, "arguments": c.arguments}
                                  for c in tool_calls or []],
                   "tool_results": [{"call_id": r.call_id, "content": r.content,
                                     "is_error": r.is_error} for r in tool_results or []],
                   "usage": usage or {}}
            rec.update(extra)
            out.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
            out.flush()

        log(0, "run_start", ts=datetime.now(timezone.utc).isoformat(), model=model.name)
        steps = 0
        try:
            conv = model.start(system, toolbox.specs())

            def step(**kw) -> Turn:
                nonlocal steps
                turn = conv.step(**kw)
                steps += 1
                extra = {}
                if steps == 1:
                    extra["model"] = getattr(conv, "model_name", model.name)
                log(steps, "assistant", turn.text, turn.tool_calls, usage=turn.usage, **extra)
                return turn

            turn = step(user_text=task)
            continued = False
            wrapping = False
            while True:
                if turn.stop == "refusal":
                    return AgentResult("refusal", turn.text, steps)
                if turn.stop == "max_tokens":
                    if continued:
                        return AgentResult("max_steps" if wrapping else "done", turn.text, steps)
                    continued = True
                    results = [_run_tool(toolbox, c) for c in turn.tool_calls]
                    if results:
                        log(steps, "tool", tool_results=results)
                        turn = step(tool_results=results, user_text=CONTINUE_TEXT)
                    else:
                        turn = step(user_text=CONTINUE_TEXT)
                    continue
                continued = False
                if turn.stop != "tool_use" or not turn.tool_calls:
                    return AgentResult("max_steps" if wrapping else "done", turn.text, steps)
                if wrapping and steps >= max_steps + WRAPUP_EXTRA_STEPS:
                    return AgentResult("max_steps", turn.text, steps)
                results = [_run_tool(toolbox, c) for c in turn.tool_calls]
                log(steps, "tool", tool_results=results)
                if not wrapping and steps >= max_steps:
                    wrapping = True
                    turn = step(tool_results=results, user_text=WRAPUP_TEXT)
                else:
                    turn = step(tool_results=results)
        except ModelError as e:
            return AgentResult("model_error", "", steps, str(e))
