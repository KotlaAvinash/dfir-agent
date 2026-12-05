from __future__ import annotations

import json
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path

from ..activity import ActivityLog, describe_file
from ..llm.types import ChatModel, ModelError, ToolCall, ToolResult, Turn
from .tools import ToolBox, _wrap

WRAPUP_TEXT = "Step budget reached. Record any remaining findings now, then give your final summary."
CONTINUE_TEXT = ("Your last response was cut off at the output limit and any tool calls in it were "
                 "not executed. Continue, more briefly, and repeat any tool call you still need.")
WRAPUP_EXTRA_STEPS = 3


@dataclass
class AgentResult:
    status: str  # "done" | "max_steps" | "model_error" | "refused"
    final_text: str
    steps: int
    error: str = ""


def _run_tool(toolbox: ToolBox, call: ToolCall) -> ToolResult:
    try:
        return toolbox.call(call)
    except Exception as e:  # ToolBox.call should never raise; guard anyway
        return ToolResult(call.id, _wrap(call.name, f"tool error: {type(e).__name__}: {e}"), True)


def _run_tools(toolbox: ToolBox, calls: list[ToolCall], obs: "_Obs") -> list[ToolResult]:
    out = []
    for c in calls:
        r = _run_tool(toolbox, c)
        obs.tool_result(c, r)
        out.append(r)
    return out


def _ind(text: str) -> str:
    """Indent every line so model/tool text cannot forge a block header in the agent log."""
    return "\n".join("    " + ln for ln in (str(text).splitlines() or [""]))


class _Obs:
    """Activity records and the readable agent log for one run_agent call (never raises)."""

    def __init__(self, activity: ActivityLog | None, agent_name: str) -> None:
        self.activity = activity
        self.actor = f"agent:{agent_name}"
        self.path: Path | None = None
        if activity is not None:
            try:
                self.path = activity.agent_log_path(agent_name)
            except Exception as e:  # noqa: BLE001
                activity.report_failure(e)

    def text(self, s: str) -> None:
        if self.path is None:
            return
        try:
            with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(s)
                fh.flush()
        except Exception as e:  # noqa: BLE001
            self.activity.report_failure(e)

    def header(self, model: str) -> None:
        self.text(f"===== agent {self.actor} run {self.activity.run_id if self.activity else ''} "
                  f"started {datetime.now(timezone.utc).isoformat()} model {json.dumps(model)} =====\n")

    def turn(self, step: int, turn: Turn) -> None:
        if self.activity is None:
            return
        self.activity.event("analysis", "agent_step", self.actor, "turn", message=(turn.text or "")[:500],
                            details={"step": step, "stop": turn.stop, "usage": turn.usage, "text": turn.text})
        parts = [f"--- step {step} · {datetime.now(timezone.utc).isoformat()} · stop {json.dumps(turn.stop)} "
                 f"· usage {json.dumps(turn.usage, default=str)}", "  text:", _ind(turn.text or "")]
        for c in turn.tool_calls:
            parts.append(f"  tool call {json.dumps(c.name)} id {json.dumps(c.id)}: "
                         + json.dumps(c.arguments, ensure_ascii=True, default=str))
        self.text("\n".join(parts) + "\n")

    def tool_result(self, call: ToolCall, result: ToolResult) -> None:
        if self.activity is None:
            return
        content = result.content
        self.activity.event("analysis", "agent_tool_call", self.actor, call.name,
                            status="failed" if result.is_error else "done",
                            details={"arguments": call.arguments, "result_chars": len(content),
                                     "result": content[:2000]})
        self.text(f"  result {json.dumps(call.name)} id {json.dumps(call.id)}"
                  f"{' ERROR' if result.is_error else ''}:\n{_ind(content)}\n")


def run_agent(model: ChatModel, system: str, task: str, toolbox: ToolBox, max_steps: int,
              transcript: Path, *, activity: ActivityLog | None = None,
              agent_name: str = "agent") -> AgentResult:
    if activity is None:
        return _run_agent(model, system, task, toolbox, max_steps, transcript, _Obs(None, agent_name), {})
    obs = _Obs(activity, agent_name)
    info: dict = {"model": model.name}
    action = activity.start("analysis", "agent_started", obs.actor, "run",
                            details={"model": model.name, "max_steps": max_steps})
    try:
        result = _run_agent(model, system, task, toolbox, max_steps, transcript, obs, info)
    except BaseException as e:
        action.finish("failed", error=f"{type(e).__name__}: {e}",
                      details={"model": info["model"], "max_steps": max_steps})
        raise
    status = "done" if result.status == "done" else "partial" if result.status == "max_steps" else "failed"
    outputs = [describe_file(Path(transcript), "jsonl")]
    if obs.path is not None:
        outputs.append(describe_file(obs.path, "text"))
    action.finish(status, outputs=outputs, error=result.error or None,
                  message=result.status if result.status != "done" else None,
                  details={"model": info["model"], "max_steps": max_steps, "steps": result.steps,
                           "final_text": result.final_text})
    return result


def _run_agent(model: ChatModel, system: str, task: str, toolbox: ToolBox, max_steps: int,
               transcript: Path, obs: _Obs, info: dict) -> AgentResult:
    obs.header(model.name)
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
                    extra["model"] = info["model"] = getattr(conv, "model_name", model.name)
                log(steps, "assistant", turn.text, turn.tool_calls, usage=turn.usage, **extra)
                obs.turn(steps, turn)
                drain = getattr(conv, "drain_notes", None)
                for note in (drain() if drain else []):
                    log(steps, "note", note)
                    obs.text(f"  NOTE {note}\n")
                return turn

            turn = step(user_text=task)
            continued = False
            wrapping = False
            while True:
                if turn.stop == "refusal":  # never execute tool calls from a refused response
                    return AgentResult("refused", turn.text, steps,
                                       "model refused the request" + (f": {turn.text[:300]}" if turn.text else ""))
                if turn.stop == "max_tokens":  # truncated: tool calls are not executed
                    if continued:
                        return AgentResult("max_steps" if wrapping else "done", turn.text, steps)
                    continued = True
                    turn = step(user_text=CONTINUE_TEXT)
                    continue
                continued = False
                if turn.stop != "tool_use" or not turn.tool_calls:
                    return AgentResult("max_steps" if wrapping else "done", turn.text, steps)
                if wrapping and steps >= max_steps + WRAPUP_EXTRA_STEPS:
                    return AgentResult("max_steps", turn.text, steps)
                results = _run_tools(toolbox, turn.tool_calls, obs)
                log(steps, "tool", tool_results=results)
                if not wrapping and steps >= max_steps:
                    wrapping = True
                    turn = step(tool_results=results, user_text=WRAPUP_TEXT)
                else:
                    turn = step(tool_results=results)
        except ModelError as e:
            return AgentResult("model_error", "", steps, str(e))
