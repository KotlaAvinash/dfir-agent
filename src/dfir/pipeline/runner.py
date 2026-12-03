"""Pipeline runner: dependency-ordered steps over a process pool, with resume.

Timeouts: a stuck worker cannot be killed through ``concurrent.futures``. On
timeout the step is marked ``failed`` and the run continues; the worker process
may linger (and occupy a pool slot) until it finishes. If anything timed out the
pool is shut down with ``wait=False, cancel_futures=True`` so it never blocks.
"""
from __future__ import annotations

import importlib
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path

import dfir.parsers  # noqa: F401  (registers built-in parsers)
from dfir.case import Case
from dfir.custody import Custody
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.pipeline.base import StepContext, StepOutput, get_parser
from dfir.pipeline.playbooks import Playbook, load_playbook
from dfir.settings import Settings
from dfir.store.loader import delete_rows, load_rows

_OK = ("done", "partial")
_POLL_S = 0.05


@dataclass
class StepRecord:
    evidence_id: str
    step_id: str
    status: str  # done | partial | failed | skipped
    notes: list[str] = field(default_factory=list)


def _worker(parser_name: str, module: str, item: EvidenceItem, ctx: StepContext) -> StepOutput:
    """Runs in the pool process: make sure the parser's module is imported first."""
    import dfir.parsers  # noqa: F401  (registers built-in parsers)

    if module:
        importlib.import_module(module)
    return get_parser(parser_name).run(item, ctx)


def run_pipeline(case: Case, manifest: Manifest, settings: Settings, con) -> list[StepRecord]:
    custody = Custody(case.custody_path)
    steps_state: dict = case.load_state("steps")
    art_state: dict = case.load_state("artifacts")
    playbooks: dict[str, Playbook] = {}

    records: dict[tuple[str, str], StepRecord] = {}
    order: list[tuple[str, str]] = []
    todo: dict[tuple[str, str], tuple[EvidenceItem, object]] = {}  # not yet decided
    arts: dict[tuple[str, str], dict] = {}

    for item in manifest.items:
        if not item.playbook:
            continue
        pb = playbooks.get(item.playbook) or playbooks.setdefault(
            item.playbook, load_playbook(item.playbook))
        for st in pb.steps:
            key = (item.evidence_id, st.id)
            order.append(key)
            prev = steps_state.get(item.evidence_id, {}).get(st.id)
            if prev and prev.get("status") in _OK:
                records[key] = StepRecord(item.evidence_id, st.id, prev["status"],
                                          list(prev.get("notes", [])))
                arts[key] = art_state.get(item.evidence_id, {}).get(st.id, {})
            else:
                todo[key] = (item, st)

    def persist(key, rec: StepRecord, artifacts: dict | None) -> None:
        eid, sid = key
        steps_state.setdefault(eid, {})[sid] = {"status": rec.status, "notes": rec.notes}
        case.save_state("steps", steps_state)
        if artifacts is not None:
            art_state.setdefault(eid, {})[sid] = artifacts
            case.save_state("artifacts", art_state)

    def finish(key, status, notes, artifacts=None) -> None:
        rec = StepRecord(key[0], key[1], status, notes)
        records[key] = rec
        if artifacts is not None:
            arts[key] = artifacts
        persist(key, rec, artifacts if status in _OK else None)

    def complete(key, item, st, out: StepOutput) -> None:
        status, notes = out.status, list(out.notes)
        if status in _OK:
            try:
                delete_rows(con, item.evidence_id, st.parser)
                if out.rows_file and Path(out.rows_file).exists():
                    stats: dict = {}
                    load_rows(con, Path(out.rows_file), item.evidence_id, st.parser, stats)
                    if stats.get("skipped"):
                        notes.append(f"{stats['skipped']} malformed row(s) skipped")
            except Exception as e:  # noqa: BLE001
                status = "failed"
                notes.append(f"row load failed: {type(e).__name__}: {e}")
        if status in _OK and st.parser == "hash":
            item.sha256 = out.artifacts.get("sha256", item.sha256)
            item.md5 = out.artifacts.get("md5", item.md5)
            manifest.save(case.manifest_path)
        custody.record(
            "parse", tool=out.tool, tool_version=out.tool_version,
            args=[st.id, st.parser], input_sha256=item.sha256 or "",
            outputs=[str(out.rows_file)] if out.rows_file else [],
        )
        finish(key, status, notes, out.artifacts)

    def fail_unrun(key, item, st, note: str) -> None:
        custody.record("parse", args=[st.id, st.parser], input_sha256=item.sha256 or "")
        finish(key, "failed", [note])

    pool = ProcessPoolExecutor(max_workers=max(1, settings.workers))
    timed_out = False
    running: dict = {}  # future -> [key, item, st, started_at | None]
    try:
        while todo or running:
            # settle skips / launch ready steps
            progressed = True
            while progressed:
                progressed = False
                for key in list(todo):
                    item, st = todo[key]
                    deps = [(key[0], n) for n in st.needs]
                    bad = [d for d in deps if d in records and records[d].status not in _OK]
                    if bad:
                        del todo[key]
                        finish(key, "skipped",
                               [f"dependency {bad[0][1]} {records[bad[0]].status}"])
                        progressed = True
                        continue
                    if not all(d in records for d in deps):
                        continue
                    del todo[key]
                    progressed = True
                    try:
                        parser = get_parser(st.parser)
                    except KeyError:
                        fail_unrun(key, item, st, f"unknown parser {st.parser}")
                        continue
                    work = case.work_dir / item.evidence_id / st.id
                    work.mkdir(parents=True, exist_ok=True)
                    ctx = StepContext(case.dir, work, settings,
                                      {n: arts.get((key[0], n), {}) for n in st.needs})
                    fut = pool.submit(_worker, st.parser, type(parser).__module__, item, ctx)
                    running[fut] = [key, item, st, None]
            if not running:
                for key in list(todo):  # unsatisfiable (cycle) -> nothing can run
                    item, st = todo.pop(key)
                    finish(key, "skipped", ["unresolvable dependencies"])
                break
            done, _ = wait(list(running), timeout=_POLL_S, return_when=FIRST_COMPLETED)
            now = time.monotonic()
            for fut in done:
                key, item, st, _t = running.pop(fut)
                try:
                    out = fut.result()
                except Exception as e:  # noqa: BLE001
                    fail_unrun(key, item, st, f"{type(e).__name__}: {e}")
                else:
                    complete(key, item, st, out)
            for fut, meta in list(running.items()):
                if meta[3] is None:
                    if fut.running():
                        meta[3] = now
                elif now - meta[3] > settings.step_timeout_s:
                    key, item, st, _t = meta
                    del running[fut]
                    fut.cancel()
                    timed_out = True
                    fail_unrun(key, item, st, f"timeout after {settings.step_timeout_s}s")
    finally:
        if timed_out:
            pool.shutdown(wait=False, cancel_futures=True)
        else:
            pool.shutdown(wait=True)
    return [records[k] for k in order]
