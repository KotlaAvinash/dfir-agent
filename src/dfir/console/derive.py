"""Pure derivations over activity records: run status, phases, steps, agents, trail, findings.

Nothing here touches a case folder except reading tool/agent log tails; no function writes.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from dfir.activity import PHASE_DIRS
from dfir.console.caseread import case_rel

TOOL_LOG_PREFIX = "logs/3-examination/tools/"
AGENT_LOG_PREFIX = "logs/4-analysis/agents/"
PARSED_PREFIX = "03_parsed/"
LOG_TAIL_LINES = 50
LOG_TAIL_BYTES = 65536
FINAL_STATUSES = ("done", "partial", "failed", "skipped", "interrupted")
OK_STATUSES = ("done", "partial")
# a done step's note that is information, not a limitation (engine routing, reuse)
_INFO_NOTES = ("artifact_engine is dissect for", "artifact_engine both for", "reused")
# kinds whose items are attached to another (imaging logs, listings) or folded into one
ATTACHED_STATUSES = ("attached", "merged")
_NO_PLAYBOOK_NOTE = "no M1 playbook for "
NO_CREDENTIALS_FIX = "set ANTHROPIC_API_KEY (or configure config/models.yaml) and resume the case"
_REASON_MAX = 300
# anything that looks like a secret value in an error text: long unbroken token-ish runs
_SECRETISH = re.compile(r"\b(?:sk|key|tok)[-_][A-Za-z0-9_-]{8,}|[A-Za-z0-9+_-]{32,}={0,2}")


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


def evidence_paths(run_recs: list[dict]) -> list[str]:
    """The evidence paths the run was started with (its ``run_started`` record's
    ``details.evidence``): what Resume posts again. Non-text, empty and NUL entries are dropped."""
    for r in reversed(run_recs):
        if r.get("kind") == "run_started":
            ev = _details(r).get("evidence")
            if not isinstance(ev, list):
                return []
            return [p for p in ev if isinstance(p, str) and p.strip() and "\x00" not in p]
    return []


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


def step_counts(steps_or_statuses) -> dict:
    """The one definition of step counts (A7): ``finished`` = any final status (done, partial,
    failed, skipped, interrupted); ``done`` = done or partial; ``running``; ``total``. Takes the
    ``steps`` list (dicts with ``status``) or plain status strings."""
    sts = [s.get("status") if isinstance(s, dict) else s for s in steps_or_statuses]
    return {"total": len(sts), "finished": sum(1 for s in sts if s in FINAL_STATUSES),
            "done": sum(1 for s in sts if s in OK_STATUSES), "running": sum(1 for s in sts if s == "running")}


def evidence_counts(run_recs: list[dict], manifest: list[dict] | None = None) -> dict:
    """The one definition of the evidence item count (A4), shared by Identification ("N items") and
    Preservation ("h/N hashed"): an item is one identified in this run whose status is not attached
    or merged (an imaging log attached to its image, a member folded into a log source); those are
    counted apart as ``attached``. Hashed: a hash step done in this run, or a hash in the manifest
    (an item hashed by an earlier run is not hashed again)."""
    status: dict = {}
    for r in run_recs:
        if r.get("phase") == "identification" and r.get("kind") == "step_finished" \
                and r.get("action") == "identify":
            status[r.get("evidence_id")] = _details(r).get("status")
    by_id = {m.get("evidence_id"): m for m in manifest or [] if isinstance(m, dict)}
    for eid in status:  # the manifest's status is the latest (an item may be attached after identify)
        if eid in by_id and by_id[eid].get("status"):
            status[eid] = by_id[eid]["status"]
    hashed = {g["start"].get("evidence_id") if g["start"] else g["finish"].get("evidence_id")
              for g in _steps_of_phase(run_recs, "preservation")
              if g["finish"] is not None and g["finish"].get("status") in OK_STATUSES}
    hashed |= {eid for eid, m in by_id.items() if m.get("sha256")}
    items = [e for e, s in status.items() if s not in ATTACHED_STATUSES]
    attached = [e for e, s in status.items() if s in ATTACHED_STATUSES]
    return {"items": len(items), "attached": len(attached), "hashed": sum(1 for e in items if e in hashed),
            "attached_hashed": sum(1 for e in attached if e in hashed)}


def _phase_info(phase: str, run_recs: list[dict], groups: list[dict], live: bool,
                manifest: list[dict] | None = None) -> str:
    in_phase = [r for r in run_recs if r.get("phase") == phase]
    if phase in ("identification", "preservation"):
        c = evidence_counts(run_recs, manifest)
        extra = f" (+{c['attached']} attached)" if c["attached"] else ""
        if phase == "identification":
            return f"{c['items']} items{extra}"
        return f"{c['hashed']}/{c['items']} hashed{extra}"
    if phase == "examination":
        c = step_counts(_group_status(g, live) for g in groups)
        return f"{c['finished']}/{c['total']} steps finished ({c['done']} done), {c['running']} running"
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


def phase_states(run_recs: list[dict], live: bool, manifest: list[dict] | None = None) -> list[dict]:
    """One entry per phase; examination's also carries ``counts`` (``step_counts``), the numbers
    behind its "N/M steps" info, so the UI never counts steps another way."""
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
        entry = {"phase": phase, "status": status, "progress": progress,
                 "info": _phase_info(phase, run_recs, groups, live, manifest)}
        if phase == "examination":
            entry["counts"] = step_counts(_group_status(g, live) for g in groups)
        out.append(entry)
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
def _registry_entry(slug: str, settings):
    """The registry entry of a ``tool_<slug>`` step (pipeline entries first, then any entry)."""
    from dfir.toolreg.registry import load_registry, pipeline_tool_groups
    try:
        reg = load_registry(settings)
    except Exception:  # noqa: BLE001 - an unreadable user registry: no metadata, not an error
        return None
    for pool in (reg.pipeline_tools(), list(reg.entries.values())):
        names = pipeline_tool_groups(pool).get(slug)
        if names:
            return reg.get(names[0])
    return None


def step_meta(action: str, settings) -> tuple[str | None, str | None]:
    """``(family, tool_name)`` of an examination step id: ``ez_<tool>`` from the EZ catalog,
    ``tool_<slug>`` from its registry entry, ``yara_scan`` -> malware, ``dissect_<group>`` from the
    family of the artifact key covering the group's first plugin; else ``(None, None)``."""
    from dfir.eztools import catalog
    action = action or ""
    ez = catalog.tool_for_step(action)
    if ez is not None:
        return ez.family, ez.name
    if action == "yara_scan":
        return "malware", "yara"
    if action.startswith("tool_"):
        entry = _registry_entry(action[len("tool_"):], settings)
        return (entry.family, entry.name) if entry is not None else (None, None)
    if action.startswith("dissect_"):
        groups = getattr(settings, "dissect_plugin_groups", None) or {}
        plugins = groups.get(action[len("dissect_"):]) or []
        key = catalog.engine_key_for_plugin(str(plugins[0])) if plugins else None
        return (catalog.family_for_key(key) if key else None), None
    return None, None


def steps(run_recs: list[dict], case_dir: Path, live: bool, now: datetime | None = None,
          settings=None) -> list[dict]:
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
        raw_files = []
        for o in outputs:
            rel = case_rel(case_dir, o.get("path") or "") if isinstance(o, dict) else None
            if rel and rel.startswith(PARSED_PREFIX) and rel not in raw_files and _really_inside(case_dir, rel):
                raw_files.append(rel)
        family, tool_name = step_meta(action, settings)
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
            "engine": det.get("engine") if isinstance(det.get("engine"), str) else None,
            "elapsed_s": elapsed,
            "timeout_s": _int_or_none(det.get("timeout_s")),
            "command": list(src.get("command") or []),
            "outputs": outputs,
            "log_path": log_rel,
            "log_tail": _tail(Path(case_dir) / log_rel) if log_rel else None,
            "error": error,
            "worker_slot": _int_or_none(_details(start).get("worker_slot")),
            "family": family,
            "tool_name": tool_name,
            "raw_files": raw_files,
            "log": log_rel,
            "notes": [str(n) for n in det.get("notes") or [] if isinstance(n, str)],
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


# -- analysis status (A2) -------------------------------------------------------
def _reason(text) -> str | None:
    """An error text fit for the payload: one line, capped, token-like runs redacted."""
    if not isinstance(text, str) or not text.strip():
        return None
    one = _SECRETISH.sub("[redacted]", " ".join(text.split()))
    return one if len(one) <= _REASON_MAX else one[:_REASON_MAX - 1] + "…"


def analysis_status(run_recs: list[dict]) -> dict:
    """``{"state": ran|skipped|failed|not_started, "reason", "fix"}`` of the run's AI analysis, from a
    ``model_credentials_missing`` record (skipped, with the fix), the lead agent's finish record (any
    agent's when no lead ran), a failed lead stage, or the analysis phase's finish message. Never
    carries a key or an environment value: only fixed text and redacted error lines."""
    out = {"state": "not_started", "reason": None, "fix": None}
    if any(r.get("kind") == "model_credentials_missing" for r in run_recs):
        return {"state": "skipped", "reason": "no model credentials", "fix": NO_CREDENTIALS_FIX}
    starts = {r["seq"]: r for r in run_recs if r.get("kind") == "agent_started"
              and r.get("action_id") == r.get("seq") and (r.get("actor") or "").startswith("agent:")}
    finishes = [r for r in run_recs if r.get("kind") == "agent_started" and r.get("action_id") in starts
                and r.get("seq") != r.get("action_id")]
    lead = [f for f in finishes if starts[f["action_id"]].get("actor") == "agent:lead"] or finishes
    if lead:
        f = lead[-1]
        if f.get("status") in OK_STATUSES:
            return {"state": "ran", "reason": None, "fix": None}
        return {"state": "failed", "reason": _reason(f.get("error")) or f"lead {f.get('status')}", "fix": None}
    failed = [r for r in run_recs if r.get("kind") == "stage_failed" and r.get("action") == "lead"]
    if failed:
        return {"state": "failed", "reason": _reason(failed[-1].get("error")) or "lead stage failed", "fix": None}
    ends = [r for r in run_recs if r.get("phase") == "analysis" and r.get("kind") == "phase_finished"]
    if ends:
        end = ends[-1]
        msg = end.get("message") or ""
        if end.get("status") == "failed":
            return {"state": "failed", "reason": _reason(msg) or "analysis failed", "fix": None}
        if "skipped" in msg:
            return {"state": "skipped", "reason": _reason(msg), "fix": None}
        if starts:
            return {"state": "ran", "reason": None, "fix": None}
    return out


# -- evidence processing status (A3) and attached-item notes (A5) ----------------
def _limitation_note(note: str) -> bool:
    return bool(note.strip()) and not note.startswith(_INFO_NOTES)


def processing_status(item_steps: list[dict]) -> str:
    """parsed | parsed_with_limitations | failed | not_started, from an item's examination steps'
    final statuses: all ok -> parsed; any partial, a done step with a limitation note, ok steps
    mixed with failed/interrupted steps, or ok steps next to skipped ones -> parsed_with_limitations;
    every non-skipped step failed/interrupted -> failed (skipped steps are ignored, so failed plus
    skipped is failed); none (or only skipped: nothing was processed) -> not_started."""
    final = [s for s in item_steps if s.get("status") in FINAL_STATUSES]
    skipped = [s for s in final if s["status"] == "skipped"]
    final = [s for s in final if s["status"] != "skipped"]
    if not final:
        return "not_started"
    if skipped and any(s["status"] in OK_STATUSES for s in final):
        return "parsed_with_limitations"
    bad = [s for s in final if s["status"] in ("failed", "interrupted")]
    if len(bad) == len(final):
        return "failed"
    if bad or any(s["status"] == "partial" for s in final):
        return "parsed_with_limitations"
    if any(s["status"] == "done" and any(_limitation_note(n) for n in s.get("notes") or []) for s in final):
        return "parsed_with_limitations"
    return "parsed"


def evidence_items(manifest: list[dict], step_list: list[dict]) -> list[dict]:
    """The manifest items, each with ``processing`` (beside the unchanged manifest ``status``); an
    attached item loses the "no M1 playbook for <kind>" note (it is processed with its parent)."""
    by: dict = {}
    for s in step_list:
        by.setdefault(s.get("evidence_id"), []).append(s)
    out = []
    for it in manifest:
        it = dict(it)
        if it.get("status") in ATTACHED_STATUSES and isinstance(it.get("notes"), list):
            it["notes"] = [n for n in it["notes"] if not (isinstance(n, str) and n.startswith(_NO_PLAYBOOK_NOTE))]
        it["processing"] = processing_status(by.get(it.get("evidence_id"), []))
        out.append(it)
    return out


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
