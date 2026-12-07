"""Pure derivations over activity records: run status, phases, steps, agents, trail, findings.

Nothing here touches a case folder except reading tool/agent log tails; no function writes.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from dfir.activity import PHASE_DIRS
from dfir.console.caseread import case_rel

TOOL_LOG_PREFIX = "logs/3-examination/tools/"
AGENT_LOG_PREFIX = "logs/4-analysis/agents/"
LOG_TAIL_LINES = 50
LOG_TAIL_BYTES = 65536


# -- helpers ------------------------------------------------------------------
def _parse_ts(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(timezone.utc)


def _details(rec: dict | None) -> dict:
    d = (rec or {}).get("details")
    return d if isinstance(d, dict) else {}


def _int_or_none(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _strip(actor, prefix: str) -> str:
    actor = actor or ""
    return actor[len(prefix):] if actor.startswith(prefix) else actor


def _really_inside(case_dir: Path, rel: str) -> bool:
    """True when ``rel`` still lies in the case folder once links are resolved (one resolve)."""
    try:
        real = (Path(case_dir) / rel).resolve()
    except (OSError, RuntimeError):
        return False
    return case_rel(case_dir, real) is not None


def _tail(path: Path) -> str | None:
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - LOG_TAIL_BYTES))
            data = fh.read()
    except OSError:
        return None
    lines = data.decode("utf-8", errors="replace").splitlines()
    return "\n".join(lines[-LOG_TAIL_LINES:])


# -- run status and phases ----------------------------------------------------
def run_records(records: list[dict], run_id: str | None) -> list[dict]:
    if run_id is None:
        return []
    return [r for r in records if r.get("run_id") == run_id]


def run_status(run_recs: list[dict], live: bool, lock_supported: bool) -> str:
    if not run_recs:
        return "idle"
    if live:
        return "running"
    finished = [r for r in run_recs if r.get("kind") == "run_finished"]
    if finished:
        return {"done": "done", "failed": "failed", "interrupted": "stopped"}.get(
            finished[-1].get("status"), "failed")
    return "failed" if lock_supported else "running"


def _steps_of_phase(run_recs: list[dict], phase: str) -> list[dict]:
    """Group a phase's step records: ``{"start", "finish", "interrupted"}`` per step.

    The latest start per (evidence_id, action) wins; a step_finished whose action_id is its own
    seq (no start) is a step by itself.
    """
    recs = [r for r in run_recs if r.get("phase") == phase]
    finishes: dict[int, dict] = {}
    interrupts: dict[int, dict] = {}
    orphans: list[dict] = []
    latest: dict[tuple, dict] = {}
    for r in recs:
        kind = r.get("kind")
        if kind == "step_started":
            latest[(r.get("evidence_id"), r.get("action"))] = r
        elif kind == "step_finished":
            if r.get("action_id") == r.get("seq"):
                orphans.append(r)
            else:
                finishes[r.get("action_id")] = r
        elif kind == "interrupted":
            interrupts[r.get("action_id")] = r
    groups = [{"start": s, "finish": finishes.get(s["seq"]), "interrupted": interrupts.get(s["seq"])}
              for s in latest.values()]
    groups += [{"start": None, "finish": o, "interrupted": None} for o in orphans]
    groups.sort(key=lambda g: (g["start"] or g["finish"])["seq"])
    return groups


def _group_status(g: dict, live: bool) -> str:
    if g["finish"] is not None:
        return g["finish"].get("status") or "done"
    if g["interrupted"] is not None:
        return "interrupted"
    return "running" if live else "interrupted"


def _phase_status(recs: list[dict], live: bool) -> tuple[str, dict | None]:
    starts = [r for r in recs if r.get("kind") == "phase_started"]
    if not starts:
        return "not_started", None
    start = starts[-1]
    finish = next((r for r in recs if r.get("kind") == "phase_finished"
                   and r.get("action_id") == start["seq"]), None)
    if finish is None:
        finish = next((r for r in recs if r.get("kind") == "phase_finished" and r["seq"] > start["seq"]), None)
    if finish is not None:
        status = finish.get("status")
        return ("failed" if status == "failed" else "interrupted" if status == "interrupted" else "done"), start
    if any(r.get("kind") == "interrupted" and r.get("action_id") == start["seq"] for r in recs):
        return "interrupted", start
    return ("running" if live else "interrupted"), start


def _phase_info(phase: str, run_recs: list[dict], groups: list[dict], live: bool) -> str:
    in_phase = [r for r in run_recs if r.get("phase") == phase]
    done = sum(1 for g in groups if g["finish"] is not None)
    total = len(groups)
    if phase == "identification":
        return f"{sum(1 for r in in_phase if r.get('kind') == 'step_finished' and r.get('action') == 'identify')} items"
    if phase == "preservation":
        return f"{done}/{total} hashed"
    if phase == "examination":
        running = sum(1 for g in groups if _group_status(g, live) == "running")
        return f"{done}/{total} steps, {running} running"
    if phase == "analysis":
        agents = {r.get("actor") for r in in_phase if r.get("kind") == "agent_started"}
        findings = {_details(r).get("finding_id") for r in in_phase if r.get("kind") == "finding_recorded"}
        return f"{len(agents)} agents, {len(findings)} findings"
    verdicts: dict = {}
    for r in run_recs:
        if r.get("kind") == "finding_verified":
            verdicts[_details(r).get("finding_id")] = _details(r).get("decision")
    verified = sum(1 for d in verdicts.values() if d == "verified")
    rejected = sum(1 for d in verdicts.values() if d == "rejected")
    return f"{verified} verified, {rejected} rejected"


def phase_states(run_recs: list[dict], live: bool) -> list[dict]:
    out = []
    for phase in PHASE_DIRS:
        recs = [r for r in run_recs if r.get("phase") == phase]
        status, _start = _phase_status(recs, live)
        groups = _steps_of_phase(run_recs, phase)
        if status == "not_started":
            progress = 0
        elif not _open(recs):
            progress = 100
        else:
            started = sum(1 for g in groups if g["start"] is not None)
            finished = sum(1 for g in groups if g["start"] is not None and g["finish"] is not None)
            progress = round(finished / started * 100) if started else 0
        out.append({"phase": phase, "status": status, "progress": progress,
                    "info": _phase_info(phase, run_recs, groups, live)})
    return out


def _open(recs: list[dict]) -> bool:
    """True when the phase has a start without a finish (progress is not 100)."""
    starts = [r for r in recs if r.get("kind") == "phase_started"]
    if not starts:
        return False
    return not any(r.get("kind") == "phase_finished" and r["seq"] > starts[-1]["seq"] for r in recs)


def current_phase(phases: list[dict]) -> str | None:
    for p in reversed(phases):
        if p["status"] != "not_started":
            return p["phase"]
    return None


def run_started_ts(run_recs: list[dict]) -> str | None:
    return run_recs[0].get("ts_start") if run_recs else None


def elapsed_s(run_recs: list[dict], live: bool, now: datetime | None = None) -> int | None:
    if not run_recs:
        return None
    t0 = _parse_ts(run_recs[0].get("ts_start"))
    if t0 is None:
        return None
    t1 = _now(now) if live else _parse_ts(run_recs[-1].get("ts_end") or run_recs[-1].get("ts_start"))
    if t1 is None:
        return None
    return round((t1 - t0).total_seconds())


# -- steps ----------------------------------------------------------------------
def steps(run_recs: list[dict], case_dir: Path, live: bool, now: datetime | None = None) -> list[dict]:
    out = []
    for g in _steps_of_phase(run_recs, "examination"):
        start, finish, intr = g["start"], g["finish"], g["interrupted"]
        src = finish or start
        evidence_id = src.get("evidence_id")
        action = src.get("action") or ""
        action_id = start["seq"] if start else finish["seq"]
        det = _details(finish)
        outputs = list(finish.get("outputs") or []) if finish else []
        log_rel = None
        for o in outputs:
            rel = case_rel(case_dir, o.get("path") or "") if isinstance(o, dict) else None
            if rel and rel.startswith(TOOL_LOG_PREFIX):
                log_rel = rel
                break
        if log_rel is not None and not _really_inside(case_dir, log_rel):
            log_rel = None  # a link out of the case folder: no path, no tail
        status = _group_status(g, live)
        elapsed = None
        if finish is not None:
            elapsed = finish.get("duration_s")
        elif status == "running" and start is not None:
            t0 = _parse_ts(start.get("ts_start"))
            if t0 is not None:
                elapsed = round((_now(now) - t0).total_seconds())
        error = finish.get("error") if finish else (intr or {}).get("error")
        out.append({
            "step_id": f"{evidence_id}-{action}" if evidence_id else action,
            "action_id": action_id,
            "tool": (src.get("tool") or "") or _strip(src.get("actor"), "tool:"),
            "tool_version": src.get("tool_version") or None,
            "action": action,
            "evidence_id": evidence_id,
            "status": status,
            "rows": _int_or_none(det.get("rows_loaded")),
            "elapsed_s": elapsed,
            "timeout_s": _int_or_none(det.get("timeout_s")),
            "command": list(src.get("command") or []),
            "outputs": outputs,
            "log_path": log_rel,
            "log_tail": _tail(Path(case_dir) / log_rel) if log_rel else None,
            "error": error,
            "worker_slot": _int_or_none(_details(start).get("worker_slot")),
        })
    out.sort(key=lambda s: s["action_id"])
    return out


def tools_running(run_recs: list[dict], live: bool) -> int:
    if not live:
        return 0
    closed = {r.get("action_id") for r in run_recs if r.get("kind") in ("step_finished", "interrupted")
              and r.get("action_id") != r.get("seq")}
    return sum(1 for r in run_recs if r.get("kind") == "step_started" and r["seq"] not in closed)


# -- agents ---------------------------------------------------------------------
def agents(records: list[dict], case_dir: Path, live_run: str | None) -> list[dict]:
    """One entry per (agent name, run) that has an ``agent_started``: newest run first, then by name."""
    starts: dict[tuple[str, str | None], dict] = {}
    run_first: dict[str | None, int] = {}
    for r in records:  # ascending seq: the latest start per (name, run) wins
        run_first.setdefault(r.get("run_id"), r.get("seq") or 0)
        if r.get("kind") == "agent_started" and r.get("action_id") == r.get("seq") \
                and (r.get("actor") or "").startswith("agent:"):
            starts[(_strip(r["actor"], "agent:"), r.get("run_id"))] = r
    order = sorted(starts, key=lambda k: (-run_first.get(k[1], 0), k[0]))
    out = []
    for name, run_id in order:
        start = starts[(name, run_id)]
        actor = start["actor"]
        mine = [r for r in records if r.get("actor") == actor and r.get("run_id") == run_id]
        finish = next((r for r in mine if r.get("kind") == "agent_started" and r.get("action_id") == start["seq"]
                       and r["seq"] != start["seq"]), None)
        intr = any(r.get("kind") == "interrupted" and r.get("action_id") == start["seq"] for r in records)
        if finish is not None:
            fs = finish.get("status")
            status = "done" if fs in ("done", "partial") else "failed" if fs == "failed" else "stopped"
        elif intr:
            status = "stopped"
        else:
            status = "running" if run_id == live_run else "stopped"
        current = next((r["message"] for r in reversed(mine) if r.get("message")), None)
        if current is None:
            last = mine[-1]
            current = f"{last.get('kind')}: {last.get('action')}"
        log_rel = None
        for o in (finish.get("outputs") if finish else None) or []:
            rel = case_rel(case_dir, o.get("path") or "") if isinstance(o, dict) else None
            if rel and rel.startswith(AGENT_LOG_PREFIX):
                log_rel = rel
                break
        if log_rel is None:
            guess = f"{AGENT_LOG_PREFIX}{name}-{run_id}.log"
            if (Path(case_dir) / guess).is_file():
                log_rel = guess
        out.append({
            "name": name,
            "role": {"lead": "Lead investigator"}.get(name, f"{name} agent"),
            "model": _details(start).get("model"),
            "status": status,
            "run_id": run_id,
            "current_action": current,
            "steps_used": sum(1 for r in mine if r.get("kind") == "agent_step"),
            "step_budget": _details(start).get("max_steps"),
            "log_path": log_rel,
        })
    return out


def agents_active(agent_list: list[dict]) -> int:
    return sum(1 for a in agent_list if a.get("status") == "running")


# -- trail ----------------------------------------------------------------------
def trail(records: list[dict], name: str, run_id: str, after: int = 0, limit: int = 50) -> dict | None:
    actor = f"agent:{name}"
    mine = [r for r in records if r.get("actor") == actor and r.get("run_id") == run_id]
    if not mine:
        return None
    entries: list[dict] = []
    step = 0

    def add(rec: dict, kind: str, text: str, *, tool=None, args=None, is_error=False) -> None:
        entries.append({"index": len(entries) + 1, "ts": rec.get("ts_start"), "step": step, "kind": kind,
                        "text": text, "tool": tool, "args": args, "is_error": is_error})

    for r in mine:
        kind, det = r.get("kind"), _details(r)
        if kind == "agent_step":
            step = _int_or_none(det.get("step")) or step
            add(r, "thought", det.get("text") or r.get("message") or "")
        elif kind == "agent_tool_call":
            action = r.get("action") or ""
            arguments = det.get("arguments") if isinstance(det.get("arguments"), dict) else {}
            add(r, "tool_call", f"{action}({json.dumps(arguments, default=str)})", tool=action, args=arguments)
            add(r, "tool_result", det.get("result") or "", is_error=r.get("status") == "failed")
        elif kind == "finding_recorded":
            text = r.get("message") or f"recorded F{det.get('finding_id')} ({det.get('severity')}) {det.get('title')}"
            add(r, "finding", text)
    page = [e for e in entries if e["index"] > after][:max(limit, 0)]
    more = bool(page) and page[-1]["index"] < len(entries)
    return {"entries": page, "next_after": page[-1]["index"] if more else None}


# -- findings from the activity log ---------------------------------------------
def recorded_ts_map(records: list[dict]) -> dict[int, str]:
    out: dict[int, str] = {}
    for r in records:
        if r.get("kind") == "finding_recorded":
            fid = _int_or_none(_details(r).get("finding_id"))
            if fid is not None:
                out[fid] = r.get("ts_start")
    return out


def activity_findings(records: list[dict]) -> list[dict]:
    recorded: dict[int, dict] = {}
    verified: dict[int, dict] = {}
    for r in records:
        fid = _int_or_none(_details(r).get("finding_id"))
        if fid is None:
            continue
        if r.get("kind") == "finding_recorded":
            recorded[fid] = r
        elif r.get("kind") == "finding_verified":
            verified[fid] = r
    out = []
    for fid in sorted(set(recorded) | set(verified)):
        rec, ver = recorded.get(fid), verified.get(fid)
        det, vdet = _details(rec), _details(ver)
        decision = vdet.get("decision")
        status = decision if decision in ("verified", "rejected") else "draft"
        out.append({
            "id": f"F{fid}",
            "title": det.get("title") or "",
            "severity": det.get("severity") or "info",
            "status": status,
            "agent": _strip((rec or {}).get("actor"), "agent:"),
            "mitre": list(det.get("mitre") or []),
            "event_ids": list(det.get("event_ids") or []),
            "summary": "",
            "reason": (vdet.get("verify_note") or None) if status == "rejected" else None,
            "recorded_ts": rec.get("ts_start") if rec else None,
            "confidence": det.get("confidence"),
        })
    return out
