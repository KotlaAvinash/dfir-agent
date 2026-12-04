"""Pipeline runner: dependency-ordered steps, one spawned process per step, with resume.

At most ``settings.workers`` step processes are alive at once. The timeout clock
starts when a step's process starts; on timeout the process is terminated (then
killed) so nothing lingers. A child that dies without a result (crash) fails only
its own step.
"""
from __future__ import annotations

import importlib
import multiprocessing as mp
import time
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path

import dfir.parsers  # noqa: F401  (registers built-in parsers)
from dfir.case import Case
from dfir.custody import Custody
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.pipeline.base import StepContext, StepOutput, get_parser
from dfir.pipeline.playbooks import USE_SETTINGS, Playbook, load_playbook
from dfir.settings import Settings
from dfir.store.loader import delete_rows, load_rows

_OK = ("done", "partial")
_POLL_S = 0.02
_STARTUP_GUARD_S = 120  # spawn + imports must finish within this, no 'started' otherwise


@dataclass
class StepRecord:
    evidence_id: str
    step_id: str
    status: str  # done | partial | failed | skipped
    notes: list[str] = field(default_factory=list)


def _child(conn, parser_name: str, module: str, item: EvidenceItem, ctx: StepContext) -> None:
    """Runs in the step process: import the parser's module, run, send the result."""
    try:
        import dfir.parsers  # noqa: F401  (registers built-in parsers)

        if module:
            importlib.import_module(module)
        parser = get_parser(parser_name)
        conn.send(("started", None))  # imports done: the parent starts the step clock now
        conn.send(("ok", parser.run(item, ctx)))
    except BaseException as e:  # noqa: BLE001
        conn.send(("err", f"{type(e).__name__}: {e}"))
    finally:
        conn.close()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _stop(proc) -> None:
    proc.terminate()
    proc.join(2)
    if proc.is_alive():
        proc.kill()
        proc.join(5)


def forget_evidence(case: Case, evidence_id: str) -> None:
    """Drop an evidence item's step results so every step reruns (its file changed)."""
    for name in ("steps", "artifacts"):
        state = case.load_state(name)
        if evidence_id in state:
            del state[evidence_id]
            case.save_state(name, state)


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

    def complete(key, item, st, out: StepOutput, started: str = "") -> None:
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
        finished = _now()
        if status in _OK and st.parser == "hash":
            item.sha256 = out.artifacts.get("sha256", item.sha256)
            item.md5 = out.artifacts.get("md5", item.md5)
            manifest.save(case.manifest_path)
            custody.record(
                "hash", tool=out.tool, tool_version=out.tool_version,
                args=[item.path.name, *(s.name for s in item.segments)],
                input_sha256=item.sha256 or "",
                outputs=[f"sha256:{item.sha256}", f"md5:{item.md5}"],
                evidence_id=item.evidence_id, command=list(out.command),
                started_utc=started, finished_utc=finished, sha256=item.sha256, md5=item.md5)
        custody.record(
            "parse", tool=out.tool, tool_version=out.tool_version,
            args=[st.id, st.parser], input_sha256=item.sha256 or "",
            outputs=[str(out.rows_file)] if out.rows_file else [],
            evidence_id=item.evidence_id, step=st.id, status=status, command=list(out.command),
            started_utc=started, finished_utc=finished,
        )
        finish(key, status, notes, out.artifacts)

    def fail_unrun(key, item, st, note: str, started: str = "") -> None:
        custody.record("parse", tool=st.parser, args=[st.id, st.parser],
                       input_sha256=item.sha256 or "", evidence_id=item.evidence_id, step=st.id,
                       status="failed", command=[], started_utc=started or _now(),
                       finished_utc=_now(), error=note)
        finish(key, "failed", [note])

    def step_timeout(st):
        """Per-step ``timeout_s`` from the playbook (None = no limit), else the global setting."""
        return settings.step_timeout_s if st.timeout_s == USE_SETTINGS else st.timeout_s

    mpctx = mp.get_context("spawn")
    workers = max(1, settings.workers)
    ready: list = []  # (key, item, st, ctx, module)
    running: list = []  # [key, item, st, proc, conn, spawned_at, run_started_at | None]
    try:
        while todo or ready or running:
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
                    ready.append((key, item, st, ctx, type(parser).__module__))
            while ready and len(running) < workers:
                key, item, st, ctx, module = ready.pop(0)
                try:
                    parent_conn, child_conn = mpctx.Pipe(duplex=False)
                    proc = mpctx.Process(target=_child, daemon=True,
                                         args=(child_conn, st.parser, module, item, ctx))
                    proc.start()
                    child_conn.close()
                except Exception as e:  # noqa: BLE001
                    fail_unrun(key, item, st, f"could not start worker: {type(e).__name__}: {e}")
                    continue
                running.append([key, item, st, proc, parent_conn, time.monotonic(), None, _now()])
            if not running:
                if not ready:
                    for key in list(todo):  # unsatisfiable (cycle)
                        item, st = todo.pop(key)
                        finish(key, "skipped", ["unresolvable dependencies"])
                continue
            time.sleep(_POLL_S)
            for r in list(running):
                key, item, st, proc, conn, spawned, run_started, started_utc = r
                msg = None
                eof = False

                def drain():
                    nonlocal msg, eof
                    try:
                        while msg is None and conn.poll():
                            m = conn.recv()
                            if m[0] == "started":
                                r[6] = time.monotonic()
                            else:
                                msg = m
                    except (EOFError, OSError):
                        eof = True

                drain()
                if msg is None and not proc.is_alive():
                    drain()  # result may have landed just before exit
                    if msg is None:
                        proc.join(5)
                        running.remove(r)
                        conn.close()
                        fail_unrun(key, item, st, f"worker crashed (exitcode {proc.exitcode})",
                                   started_utc)
                        continue
                if msg is not None:
                    running.remove(r)
                    conn.close()
                    proc.join(5)
                    if proc.is_alive():
                        _stop(proc)
                    if msg[0] == "ok":
                        complete(key, item, st, msg[1], started_utc)
                    else:
                        fail_unrun(key, item, st, msg[1], started_utc)
                elif (r[6] is not None and (limit := step_timeout(st)) is not None
                      and time.monotonic() - r[6] > limit):
                    running.remove(r)
                    _stop(proc)
                    conn.close()
                    fail_unrun(key, item, st, f"timeout after {limit}s", started_utc)
                elif r[6] is None and time.monotonic() - spawned > _STARTUP_GUARD_S:
                    running.remove(r)
                    _stop(proc)
                    conn.close()
                    fail_unrun(key, item, st,
                               f"worker failed to start within {_STARTUP_GUARD_S}s", started_utc)
    finally:
        for r in running:  # abnormal exit: never leave children behind
            _stop(r[3])
    return [records[k] for k in order]
