"""Pipeline runner: dependency-ordered steps, one spawned process per step, with resume.

At most ``settings.workers`` step processes are alive at once. The timeout clock
starts when a step's process starts; on timeout the process is terminated (then
killed) so nothing lingers; complete lines it had already written to its work dir's
rows.jsonl are loaded and the step is ``partial`` (else it fails). A child that dies
without a result (crash) fails only its own step.

Rows are inserted off the scheduling loop by a ``RowLoader`` thread, in step-key order (see
``dfir.store.loader``): a step whose process finished with rows waits for its load before it is
recorded (activity, custody, state), so a step whose rows were not inserted is never saved as done
and the next run loads it again. Dependants do not wait for the load: ``needs`` / ``after`` are
satisfied by the step process's own outcome (steps read their inputs from disk, not from the
store), so a slow load never holds up the steps after it. A load that fails makes its step
``failed`` with a "row load failed" note.
"""
from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import multiprocessing as mp
import os
import shutil
import stat
import time
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path

import psutil

import dfir.parsers  # noqa: F401  (registers built-in parsers)
from dfir.activity import Action, ActivityLog, OutputFile, describe_file
from dfir.case import Case
from dfir.custody import Custody
from dfir.intake import acquisition
from dfir.logs.profiles import load_profiles
from dfir.pathsafe import long_path
from dfir.intake.log_sources import parse_context
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.parsers.dissect_windows import owned_plugins
from dfir.pipeline import avblock
from dfir.pipeline import base as pbase
from dfir.pipeline.base import StepContext, StepOutput, get_parser
from dfir.pipeline.playbooks import USE_SETTINGS, Playbook, load_playbook
from dfir.settings import Settings
from dfir.store.artifacts import load_artifact_index, merge_index_part
from dfir.store.loader import LoadResult, RowLoader, delete_rows

_OK = ("done", "partial")
_POLL_S = 0.02
_STARTUP_GUARD_S = 120  # spawn + imports must finish within this, no 'started' otherwise
_TAIL_LINES = 50
_TAIL_BYTES = 64 * 1024
_ROWS = "rows.jsonl"  # the conventional rows file in a step's work dir (partial load on timeout)
# step state of a step whose process finished OK but whose rows were not yet loaded: the next run
# loads them from the saved rows file (in key order) instead of running the step again
_PENDING = "pending_load"


# the top-level folders of a case (layout 2): where an old absolute path is re-based after a move
_CASE_TOP = frozenset({"_system", "00_brief", "01_evidence", "02_extracted", "03_parsed", "04_detections",
                       "05_timeline", "06_analysis", "07_reports", "logs"})


def _norm(p) -> str:
    return os.path.normcase(os.path.abspath(str(p)))


def _case_rel(path, case_dir) -> str:
    """``path`` relative to the case folder (POSIX separators) when it is inside it, else as given:
    the case folder may be moved between runs."""
    if case_dir is None:
        return str(path)
    try:
        return Path(path).resolve().relative_to(Path(case_dir).resolve()).as_posix()
    except (ValueError, OSError):
        return str(path)


def _in_case(value, case_dir) -> Path:
    """The path ``_case_rel`` stored. An absolute path outside ``case_dir`` (written before paths were
    stored relative, by a case folder that has since moved) is re-based under ``case_dir`` from its
    first case-layout folder (``_system``, ``02_extracted``, ...) when the file is there."""
    p = Path(value)
    if case_dir is None:
        return p
    base = Path(case_dir)
    if not p.is_absolute():
        return base / p
    root = _norm(base)
    if _norm(p) == root or _norm(p).startswith(root.rstrip("\\/") + os.sep):
        return p
    parts = p.parts
    cands = [base.joinpath(*parts[i:]) for i in range(1, len(parts)) if parts[i] in _CASE_TOP]
    for c in cands:
        if c.exists():
            return c
    if p.exists() or not cands:
        return p
    return cands[-1]  # gone from both places: where it would be now


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with long_path(Path(path)).open("rb") as fh:
        while chunk := fh.read(8 << 20):
            h.update(chunk)
    return h.hexdigest()


def _declared_sha(outputs, rows_value) -> str | None:
    """SHA-256 the step declared for its rows file (``outputs`` as objects or payload dicts)."""
    want = _norm(rows_value)
    for o in outputs or []:
        path = o.get("path") if isinstance(o, dict) else getattr(o, "path", None)
        sha = o.get("sha256") if isinstance(o, dict) else getattr(o, "sha256", None)
        if path and sha and _norm(path) == want:
            return sha
    return None


def _pending_payload(out: StepOutput, rows: Path | None, started: str, timed_out, status: str,
                     notes: list[str], case_dir=None) -> dict:
    """What recording a finished step needs once its rows are in (JSON for the step state). The rows
    file is stored relative to ``case_dir`` (the folder may move) with its declared SHA-256 (it is
    checked before the rows are loaded on a later run)."""
    return {"status": status, "notes": list(notes),
            "rows_file": _case_rel(rows, case_dir) if rows else None,
            "rows_sha256": _declared_sha(getattr(out, "outputs", None), rows) if rows else None,
            "artifacts": out.artifacts, "tool": out.tool, "tool_version": out.tool_version,
            "command": [str(c) for c in out.command],
            "outputs": [o.to_dict() if isinstance(o, OutputFile) else str(o)
                        for o in getattr(out, "outputs", None) or []],
            "log_file": str(out.log_file) if getattr(out, "log_file", None) else None,
            "blocked": [str(b) for b in getattr(out, "blocked", None) or []],
            "started": started, "timed_out": timed_out}


def _pending_problem(p: dict, case_dir) -> str | None:
    """Why the rows file of a pending payload must not be loaded (None: it is the file the step
    wrote: present, with the SHA-256 recorded when the step finished)."""
    if not p.get("rows_file"):
        return None
    path = _in_case(p["rows_file"], case_dir)
    if not path.is_file():
        return f"its rows file {path.name} is missing"
    want = p.get("rows_sha256") or _declared_sha(p.get("outputs"), p["rows_file"])
    if not want:
        return f"no SHA-256 was recorded for its rows file {path.name}"
    try:
        got = _sha256(path)
    except OSError as e:
        return f"its rows file {path.name} cannot be read ({type(e).__name__}: {e})"
    if got.lower() != str(want).lower():
        return (f"its rows file {path.name} changed since the step finished (SHA-256 {got}, "
                f"recorded {want})")
    return None


def _restore_output(p: dict, case_dir=None) -> StepOutput:
    """The StepOutput of a pending payload; its paths re-based under ``case_dir`` (moved case)."""
    outputs = []
    for o in p.get("outputs") or []:
        try:
            if isinstance(o, dict):
                o = OutputFile(**o)
                if case_dir is not None and o.path:
                    moved = _in_case(o.path, case_dir)
                    o.path, o.folder = str(moved), str(moved.parent)
            outputs.append(o)
        except TypeError:
            outputs.append(str(o))
    return StepOutput(p.get("status", "done"),
                      _in_case(p["rows_file"], case_dir) if p.get("rows_file") else None,
                      dict(p.get("artifacts") or {}), list(p.get("notes") or []),
                      tool=p.get("tool") or "", tool_version=p.get("tool_version") or "",
                      command=list(p.get("command") or []), outputs=outputs,
                      log_file=_in_case(p["log_file"], case_dir) if p.get("log_file") else None,
                      blocked=[str(b) for b in p.get("blocked") or []])


@dataclass
class StepRecord:
    evidence_id: str
    step_id: str
    status: str  # done | partial | failed | skipped
    notes: list[str] = field(default_factory=list)
    # (path, file, size) of the declared outputs that were intact when the step was recorded
    watch: list = field(default_factory=list, repr=False, compare=False)


def _child(conn, parser_name: str, module: str, item: EvidenceItem, ctx: StepContext) -> None:
    """Runs in the step process: import the parser's module, run, send the result."""
    try:
        import dfir.parsers  # noqa: F401  (registers built-in parsers)

        if module:
            importlib.import_module(module)
        parser = get_parser(parser_name)
        info = None  # optional describe(): tool / version / command, kept if the step times out
        describe = getattr(parser, "describe", None)
        if callable(describe):
            try:
                info = describe(item, ctx)
            except Exception:  # noqa: BLE001
                info = None
        conn.send(("started", info))  # imports done: the parent starts the step clock now
        out = parser.run(item, ctx)
        _hash_outputs(out)
        conn.send(("ok", out))
    except BaseException as e:  # noqa: BLE001
        conn.send(("err", f"{type(e).__name__}: {e}"))
    finally:
        conn.close()


def _hash_outputs(out: StepOutput) -> None:
    """Fill size/sha256 of declared outputs here, in the step process (never in the parent).
    The rows file is JSONL by the StepOutput contract, so it is declared even if the parser didn't."""
    filled: list = []
    for o in getattr(out, "outputs", None) or []:
        try:
            if isinstance(o, OutputFile) and not (o.sha256 and o.md5):
                o = describe_file(Path(o.path), o.format, o.rows)
            elif isinstance(o, (str, os.PathLike)):  # undeclared format: still describe it
                o = describe_file(Path(o), "unknown")
        except Exception:  # noqa: BLE001 - the activity log converts what is left
            pass
        filled.append(o)
    rows_file = getattr(out, "rows_file", None)
    if rows_file and Path(rows_file).is_file():
        rp = str(Path(rows_file).resolve())
        if not any(isinstance(o, OutputFile) and o.path == rp for o in filled):
            filled.append(describe_file(Path(rows_file), "jsonl"))
    out.outputs = filled


def _tail(path: Path, n: int = _TAIL_LINES) -> str:
    """Last ``n`` lines of a (possibly huge, possibly non-UTF-8) file."""
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        size = fh.tell()
        fh.seek(max(0, size - _TAIL_BYTES))
        data = fh.read()
    lines = data.decode("utf-8", errors="replace").splitlines()
    if size > _TAIL_BYTES and lines:
        lines = lines[1:]  # first line is probably cut
    return "\n".join(lines[-n:])


def _keep_complete_lines(path: Path) -> int:
    """Cut ``path`` back to its last newline (a step killed mid-write leaves a partial last line)
    and return how many non-blank complete lines it holds. 0 when the file is missing."""
    if not path.is_file():
        return 0
    with open(path, "r+b") as fh:
        end = fh.seek(0, 2)
        pos = end
        while pos > 0:
            step = min(_TAIL_BYTES, pos)
            fh.seek(pos - step)
            chunk = fh.read(step)
            i = chunk.rfind(b"\n")
            if i >= 0:
                pos = pos - step + i + 1
                break
            pos -= step
        if pos != end:
            fh.truncate(pos)
    n = 0
    with open(path, "rb") as fh:
        for line in fh:
            if line.strip():
                n += 1
    return n


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _descendants(proc) -> list:
    """Every live descendant of the worker process (tool grandchildren such as hayabusa.exe).
    Taken before the worker dies: afterwards they are re-parented and can no longer be found."""
    try:
        return psutil.Process(proc.pid).children(recursive=True)
    except (psutil.Error, ValueError, AttributeError, TypeError, OSError):
        return []


def _stop(proc) -> None:
    """Stop a step worker and its whole process tree: terminate them all, wait, kill what is left.
    Never raises on a process that already exited or cannot be touched."""
    kids = _descendants(proc)
    try:
        proc.terminate()
    except Exception:  # noqa: BLE001
        pass
    for k in kids:
        try:
            k.terminate()
        except (psutil.Error, OSError):
            pass
    proc.join(2)
    try:
        _gone, alive = psutil.wait_procs(kids, timeout=2)
    except (psutil.Error, OSError):
        alive = kids
    if proc.is_alive():
        proc.kill()
        proc.join(5)
    for k in alive:
        try:
            k.kill()
        except (psutil.Error, OSError):
            pass
    if alive:
        try:
            psutil.wait_procs(alive, timeout=5)
        except (psutil.Error, OSError):
            pass


QUARANTINE_NOTE = avblock.QUARANTINE_NOTE  # (kept here: tests and callers import it from runner)


# files the pipeline itself merges, rewrites or removes (never evidence of antivirus activity)
_PIPELINE_OWNED = frozenset({"index_part.csv", "_index.csv"})


def _watched(out: StepOutput) -> list[tuple[str, str, int]]:
    """(path, file name, size) of every declared output with a known size that must stay as written."""
    watch = []
    for o in getattr(out, "outputs", None) or []:
        if not isinstance(o, OutputFile) or o.file in _PIPELINE_OWNED:
            continue  # (index files are merged / rewritten by the pipeline itself)
        if o.size_bytes is not None and not o.point_in_time:
            watch.append((o.path, o.file, int(o.size_bytes)))
    return watch


def _no_reason_note(detail: str) -> str:
    """The note a ``failed`` step gets when nothing said why (never a silent failure)."""
    return f"step failed without a reason (bug): {detail}"


def _is_removed(path: str, size: int) -> bool:
    """True when the file is gone, blocked by antivirus, unreadable or no longer the size it was
    written with (the shared check: ``avblock.is_removed``)."""
    return avblock.is_removed(path, size)


def _lost(watch, case_dir) -> list[str]:
    """Names of the watched outputs (state form: path relative to the case folder) now removed."""
    out = []
    for w in watch or []:
        try:
            path, name, size = w
            if _is_removed(str(_in_case(path, case_dir)), int(size)):
                out.append(str(name))
        except (TypeError, ValueError):
            continue
    return out


def _watch_abs(watch, case_dir) -> list[tuple[str, str, int]]:
    """The state form of a watch list (paths relative to the case folder) as StepRecord.watch."""
    out = []
    for w in watch or []:
        try:
            path, name, size = w
            out.append((str(_in_case(path, case_dir)), str(name), int(size)))
        except (TypeError, ValueError):
            continue
    return out


def recheck_outputs(records: list, activity=None, case=None) -> list[str]:
    """End-of-run check (before the exports): Defender often removes a file a little after the step
    ended. Returns the limitation text for each watched output now gone; logs ``output_removed``.
    With ``case``, the step's state entry is marked (``partial``, the note, ``rerun``) so the next run
    runs the step again instead of reusing it. Never raises."""
    found: list[str] = []
    lost: dict[tuple[str, str], list[str]] = {}
    for rec in records or []:
        for path, name, size in getattr(rec, "watch", None) or []:
            try:
                if not _is_removed(path, size):
                    continue
                msg = QUARANTINE_NOTE.format(file=name)
                found.append(msg)
                lost.setdefault((rec.evidence_id, rec.step_id), []).append(name)
                if activity is not None:
                    activity.event("examination", "output_removed", "system:pipeline", rec.step_id,
                                   status="failed", evidence_id=rec.evidence_id, message=msg,
                                   details={"path": path, "expected_size": size})
            except Exception:  # noqa: BLE001 - logging must never abort a run
                pass
    if case is not None and lost:
        try:
            state = case.load_state("steps")
            for (eid, sid), names in lost.items():
                entry = state.get(eid, {}).get(sid)
                if not isinstance(entry, dict):
                    continue
                if entry.get("status") == "done":
                    entry["status"] = "partial"
                notes = entry.setdefault("notes", [])
                for n in names:
                    if QUARANTINE_NOTE.format(file=n) not in notes:
                        notes.append(QUARANTINE_NOTE.format(file=n))
                entry["rerun"] = sorted(set(entry.get("rerun") or []) | set(names))
            case.save_state("steps", state)
        except Exception:  # noqa: BLE001 - the limitation is reported either way
            pass
    return found


def _rmtree_force(path: Path) -> None:
    """Delete a tree whose files may be read-only (extracted evidence copies)."""
    def onerr(func, p, exc):  # noqa: ARG001
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        func(p)

    shutil.rmtree(long_path(path), onexc=onerr)  # \\?\ form: files past 260 characters go too


def forget_evidence(case: Case, evidence_id: str, label: str | None = None) -> list[str]:
    """Drop an evidence item's step results so every step reruns (its file changed); also
    removes its derived files (02_extracted, 03_parsed, 04_detections under <label>, or the
    evidence id on old manifests). State is reset first; a folder that cannot be deleted (a locked
    file) is renamed aside, else left, and reported in the returned notes. Never raises on that."""
    for name in ("steps", "artifacts"):
        state = case.load_state(name)
        if evidence_id in state:
            del state[evidence_id]
            case.save_state(name, state)
    notes: list[str] = []
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for base in (case.extracted_dir, case.parsed_dir, case.detections_dir):
        d = base / (label or evidence_id)
        if not d.is_dir():
            continue
        try:
            _rmtree_force(d)
            continue
        except OSError as e:
            err = f"{type(e).__name__}: {e}"
        aside = d.with_name(f"{d.name}.stale-{stamp}")
        try:
            os.replace(d, aside)
            notes.append(f"stale folder {d} could not be removed ({err}); renamed to {aside.name}")
        except OSError as e2:
            notes.append(f"stale folder {d} could not be removed ({err}) or renamed "
                         f"({type(e2).__name__}: {e2}); its contents are out of date")
    return notes


_ANSWER_STEPS = ("log_parse", "evtx_parse")  # the steps an analyst answer can make stale


def _resume_key(item: EvidenceItem, st, settings: Settings, cache: dict, case: Case | None = None) -> str:
    """What a finished step's result depends on besides the evidence bytes ('' = nothing): for
    ``log_parse`` the profile (name and content hash), the timezone / year that matter to it and the
    host, so editing the profile or answering a question re-parses the source."""
    if st.parser == "listing_check":
        return acquisition.listing_check_key(case, item) if case is not None else ""
    cls = pbase._REGISTRY.get(st.parser)
    if cls is not None and callable(getattr(cls, "resume_key", None)):
        # the parser knows what its result depends on (an EZ step: tool version, exe hash, engines);
        # a parser whose resume_key takes ``params`` gets the group step's params (registry_tool)
        try:
            params = dict(getattr(st, "params", None) or {})
            if params and "params" in inspect.signature(cls.resume_key).parameters:
                return str(cls().resume_key(item, settings, params=params) or "")
            return str(cls().resume_key(item, settings) or "")
        except Exception:  # noqa: BLE001 - an unknown key only means 'reuse as before'
            return ""
    if getattr(st, "params", None):  # an expanded group step: editing the group's list reruns it
        key = "params:" + json.dumps(st.params, sort_keys=True)
        if st.parser == "dissect_windows":  # the plugins handed to an EZ step change the group's rows
            try:
                owned = owned_plugins([str(p) for p in st.params.get("plugins") or []], settings)
            except Exception:  # noqa: BLE001
                owned = {}
            if owned:
                key += "|engine:" + json.dumps(owned, sort_keys=True)
        return key
    if st.parser != "log_parse":
        return ""
    folder = getattr(settings, "log_profiles_dir", None)
    if folder not in cache:
        try:
            cache[folder] = load_profiles(folder).by_name
        except Exception:  # noqa: BLE001
            cache[folder] = {}
    prof = cache[folder].get(item.log_type or "")
    digest = prof.content_hash if prof else f"missing:{item.log_type}"
    tz, year = parse_context(prof, item.log_tz, item.log_year)
    return f"{item.log_type}:{digest}|{tz or ''}|{year or ''}|{item.host or ''}"


def run_pipeline(case: Case, manifest: Manifest, settings: Settings, con,
                 activity: ActivityLog | None = None, answers=None) -> list[StepRecord]:
    """Run every playbook step. With ``activity``, each step is also written to the activity
    log (start when the child signals 'started', finish with outputs and the tool log tail).

    ``answers`` (``dfir.questions.AnswerWatcher``): analyst answers recorded while the run is on are
    picked up before each log_parse / evtx_parse step starts and between scheduling waves; the
    affected source's parse steps are invalidated and queued again in this same run."""
    custody = Custody(case.custody_path)
    actions: dict[tuple[str, str], Action] = {}
    steps_state: dict = case.load_state("steps")
    art_state: dict = case.load_state("artifacts")
    playbooks: dict[str, Playbook] = {}

    step_keys: dict[tuple[str, str], str] = {}  # inputs that, when changed, make a done step stale
    profiles_by_dir: dict = {}
    records: dict[tuple[str, str], StepRecord] = {}
    # how a step's process ended (what needs/after look at); set before its rows are loaded
    settled: dict[tuple[str, str], str] = {}
    # steps whose rows the loader thread is inserting: key -> (token, what complete() saw)
    awaiting: dict[tuple[str, str], tuple[object, tuple]] = {}
    # steps an earlier run finished whose rows were still waiting to be loaded (state "pending_load")
    resumed: dict[tuple[str, str], tuple[EvidenceItem, object, dict]] = {}
    loader: RowLoader | None = None
    order: list[tuple[str, str]] = []
    todo: dict[tuple[str, str], tuple[EvidenceItem, object]] = {}  # not yet decided
    planned: dict[tuple[str, str], tuple[EvidenceItem, object]] = {}  # every step of the run
    arts: dict[tuple[str, str], dict] = {}

    blocked: dict[tuple[str, str], str] = {}  # group steps not run: stale rows could not be removed

    def migrate_expanded(eid: str, pb: Playbook) -> None:
        """Rows are keyed by step id, so a step id that leaves the playbook leaves its rows behind:
        the original id of an ``expand`` step (old cases ran dissect_windows as one step) and any
        group step whose group was renamed or removed (state entries marked ``expanded_from``). Their
        events and detections are deleted (else the new group steps would load the same events
        again), their state entries dropped and a ``step_migrated`` event written. Old work folders
        are left alone. If a delete fails its state entry is kept (the next run tries again) and this
        run's group steps of that ``expand`` step are skipped with a note, so nothing is duplicated.
        Database errors never raise from here; a state file that cannot be saved does (as for every
        other state write of the run)."""
        expanded = getattr(pb, "expanded", None) or {}
        ids = {s.id for s in pb.steps}
        stale: list[tuple[str, str, str]] = []  # (old step id, its expand step id, message)
        for sid, entry in list(steps_state.get(eid, {}).items()):
            if sid in expanded:
                stale.append((sid, sid, f"{sid} split into plugin groups; old rows removed"))
            elif isinstance(entry, dict) and entry.get("expanded_from") and sid not in ids:
                stale.append((sid, entry["expanded_from"],
                              f"{sid} is no longer a plugin group of {entry['expanded_from']}; "
                              f"old rows removed"))
        for sid, origin, message in stale:
            try:
                delete_rows(con, eid, sid)
            except Exception as e:  # noqa: BLE001
                note = (f"not run: old rows of {sid} could not be removed ({type(e).__name__}: {e}); "
                        f"they would be loaded twice. Run again to retry")
                for gid in expanded.get(origin, []):
                    blocked.setdefault((eid, gid), note)
                if activity is not None:
                    activity.report_failure(e)
                continue
            for state, name in ((steps_state, "steps"), (art_state, "artifacts")):
                if sid in state.get(eid, {}):
                    del state[eid][sid]
                    case.save_state(name, state)
            if activity is not None:
                try:
                    activity.event("examination", "step_migrated", "system:pipeline", sid, evidence_id=eid,
                                   message=message, details={"replaced_by": list(expanded.get(origin, []))})
                except Exception as e:  # noqa: BLE001 - logging must never abort a run
                    activity.report_failure(e)

    # why a step an earlier run finished is run again: noted on its record when it finishes
    rerun_why: dict[tuple[str, str], list[str]] = {}
    # every declared output of a finished step (path, name, size), intact or not: saved in its state
    # entry so a later run can see one antivirus took, and run the step again
    watch_all: dict[tuple[str, str], list] = {}
    # names of the files a finished step could not read because antivirus blocked them
    blocked_all: dict[tuple[str, str], list[str]] = {}
    submitted: set = set()  # keys handed to the loader in this run
    # keys re-queued by an answer after their load was handed over: when the rerun ends without a
    # load of its own, the old one must be superseded (else it would land for a failed step)
    superseded: set = set()

    def rerun(key, item, st, note: str) -> None:
        rerun_why.setdefault(key, []).append(note)
        todo[key] = (item, st)
        if activity is not None:
            try:
                activity.event("preservation" if st.parser == "hash" else "examination", "step_rerun",
                               "system:pipeline", st.id, evidence_id=item.evidence_id, message=note)
            except Exception as e:  # noqa: BLE001 - logging must never abort a run
                activity.report_failure(e)

    for item in manifest.items:
        if not item.playbook:
            continue
        pb = playbooks.get(item.playbook) or playbooks.setdefault(
            item.playbook, load_playbook(item.playbook, settings=settings))
        migrate_expanded(item.evidence_id, pb)
        for st in pb.steps:
            key = (item.evidence_id, st.id)
            order.append(key)
            planned[key] = (item, st)
            prev = steps_state.get(item.evidence_id, {}).get(st.id)
            want = _resume_key(item, st, settings, profiles_by_dir, case)
            if want:
                step_keys[key] = want
            pend = prev.get("pending") if prev and prev.get("status") == _PENDING else None
            if isinstance(pend, dict) and (not want or prev.get("key") == want):
                why = _pending_problem(pend, case.dir)
                if why is None:
                    # finished in an earlier run, rows not yet in the store: load them, do not rerun
                    resumed[key] = (item, st, pend)
                    settled[key] = pend.get("status", "done")
                    arts[key] = dict(pend.get("artifacts") or {})
                else:
                    rerun(key, item, st, f"the earlier run's rows were not loaded: {why}; run again")
            elif prev and prev.get("status") in _OK and (not want or prev.get("key") == want):
                gone = sorted(set(_lost(prev.get("watch"), case.dir)) | set(prev.get("rerun") or []))
                if gone:  # e.g. antivirus took it; the exclusions may have been added since
                    rerun(key, item, st, f"run again: {', '.join(gone)} removed or changed after the "
                                         f"earlier run wrote it (antivirus quarantine likely)")
                    continue
                records[key] = StepRecord(item.evidence_id, st.id, prev["status"],
                                          list(prev.get("notes", [])),
                                          watch=_watch_abs(prev.get("watch"), case.dir))
                settled[key] = prev["status"]
                arts[key] = art_state.get(item.evidence_id, {}).get(st.id, {})
            else:
                todo[key] = (item, st)

    def follows_inputs(st) -> bool:
        """Steps that read what the steps they come after wrote (listing_check, the EZ tool steps on
        02_extracted): redone when one of those runs again."""
        return st.parser == "listing_check" or bool(
            getattr(pbase._REGISTRY.get(st.parser), "follows_inputs", False))

    # A reused step whose input is produced again is stale: a step whose ``needs`` (transitively)
    # include a step re-run for a reason (its output was removed, its pending rows changed) ran on
    # that step's earlier, incomplete output; listing_check and the EZ tool steps (follows_inputs)
    # read what the steps they come ``after`` / ``need`` wrote, so they are redone whenever one of
    # them runs. Plain ``after`` is ordering only for every other step.
    moved = True
    while moved:
        moved = False
        for key in [k for k in order if k in records]:
            item, st = planned[key]
            src = next((n for n in st.needs if (key[0], n) in rerun_why), None)
            redo_follow = follows_inputs(st) and any((key[0], n) in todo for n in [*st.after, *st.needs])
            if src is None and not redo_follow:
                continue
            records.pop(key)
            settled.pop(key, None)
            arts.pop(key, None)
            if src is not None:
                rerun(key, item, st, f"run again: input step {src} was re-run")
            else:
                todo[key] = (item, st)
            moved = True
    if activity is not None:  # the new run's view shows every step, reused ones too
        for key in [k for k in order if k in records]:
            item, st = planned[key]
            activity.event("preservation" if st.parser == "hash" else "examination",
                           "step_finished", f"tool:{st.parser}", st.id, status=records[key].status,
                           evidence_id=item.evidence_id, message="reused from earlier run")

    def state_entry(key, status: str, notes: list[str]) -> dict:
        eid, sid = key
        entry = steps_state.setdefault(eid, {})[sid] = {"status": status, "notes": notes}
        if key in step_keys:
            entry["key"] = step_keys[key]
        origin = getattr(planned.get(key, (None, None))[1], "expanded_from", None)
        if origin:  # a group step: found and cleaned up if its group is renamed or removed later
            entry["expanded_from"] = origin
        return entry

    def persist(key, rec: StepRecord, artifacts: dict | None, notes: list[str] | None = None) -> None:
        eid, sid = key
        entry = state_entry(key, rec.status, rec.notes if notes is None else notes)
        if rec.status in _OK and watch_all.get(key):  # paths relative to the case: it may be moved
            entry["watch"] = [[_case_rel(p, case.dir), n, s] for p, n, s in watch_all[key]]
        if rec.status in _OK and blocked_all.get(key):  # antivirus blocked a read: run it again
            entry["rerun"] = list(blocked_all[key])
        case.save_state("steps", steps_state)
        if artifacts is not None:
            art_state.setdefault(eid, {})[sid] = artifacts
            case.save_state("artifacts", art_state)

    def finish(key, status, notes, artifacts=None) -> None:
        if status == "failed" and not any(str(n).strip() for n in notes or []):
            # B3: a failed step always says why; a silent failure is a bug, and is called one
            notes = [*(notes or []), _no_reason_note("no note was recorded for this failure")]
        why = rerun_why.pop(key, [])  # this run's record says why it ran again; the state does not,
        rec = StepRecord(key[0], key[1], status, [*why, *notes])  # (a later reuse would repeat it)
        records[key] = rec
        # a step handed to the loader keeps its process outcome here even if the load fails, so
        # whether its dependants run never depends on how fast the load went
        settled.setdefault(key, status)
        if artifacts is not None:
            arts[key] = artifacts
        if loader is not None:
            if key in superseded:  # re-queued, no load of its own: drop the old one still waiting
                superseded.discard(key)
                loader.submit(key, None, object())  # (its result has no awaiting entry: ignored)
            else:  # its slot in the load order is free (a no-op after a submit)
                loader.release(key)
        persist(key, rec, artifacts if status in _OK else None, notes)

    def phase_of(st) -> str:
        return "preservation" if st.parser == "hash" else "examination"

    def act_start(key, item, st) -> Action | None:
        if activity is None:
            return None
        if key not in actions:
            if st.parser == "hash":  # the hash covers the image and every segment (or member)
                inputs = [{"path": str(f), "evidence_id": item.evidence_id}
                          for f in (item.members[:500] or (item.path, *item.segments))]
            else:
                inputs = [{"path": str(item.path), "evidence_id": item.evidence_id, "sha256": item.sha256,
                           "md5": item.md5}]
            actions[key] = activity.start(
                phase_of(st), "step_started", f"tool:{st.parser}", st.id, evidence_id=item.evidence_id,
                inputs=inputs)
        return actions[key]

    def seq_kw(seq: int | None) -> dict:
        return {} if seq is None else {"activity_seq": seq}

    def copy_tool_log(key, out: StepOutput) -> tuple[list[OutputFile], str | None]:
        """Stream the tool's raw console log into logs/3-examination/tools; return its tail."""
        src = getattr(out, "log_file", None)
        if activity is None or not src:
            return [], None
        try:
            src = Path(src)
            if not src.is_file():
                return [], None
            dest = activity.tool_log_path(key[0], key[1])
            with open(src, "rb") as fi, open(dest, "wb") as fo:
                shutil.copyfileobj(fi, fo)
            return [describe_file(dest, "text")], _tail(dest)
        except Exception as e:  # noqa: BLE001 - logging must never abort a run
            activity.report_failure(e)
            return [], None

    def merge_extraction_index(key, item, st, notes: list[str]) -> None:
        """Fold the step's index_part.csv into 02_extracted/<label>/_index.csv (only this parent
        process writes it, so parallel extraction steps never collide) and reload `artifacts`."""
        part = case.work_dir / item.evidence_id / st.id / "index_part.csv"
        if not part.is_file():
            return
        try:
            index = case.extracted_dir / (item.label or item.evidence_id) / "_index.csv"
            merge_index_part(index, part, st.id)
            load_artifact_index(con, index, item.evidence_id)
            if activity is not None:
                idx_out = describe_file(index, "csv")
                idx_out.point_in_time = True  # rewritten by each later extraction step
                activity.event("examination", "artifact_written", "system:pipeline", "extracted_index",
                               evidence_id=item.evidence_id, outputs=[idx_out],
                               details={"point_in_time": True},
                               message=f"extraction index updated by {st.id}")
        except Exception as e:  # noqa: BLE001 - never lose the step over its index
            notes.append(f"extraction index not merged: {type(e).__name__}: {e}")

    def complete(key, item, st, out: StepOutput, started: str = "", timed_out=None) -> None:
        """``timed_out``: the limit a killed step hit; its partial rows were kept (see
        timed_out_rows) and the note counts the rows actually loaded.

        A step with rows is handed to the loader thread and recorded (``settle``) when its load
        result comes back (``loaded``); any other step is recorded now."""
        status, notes = out.status, list(out.notes)
        merge_extraction_index(key, item, st, notes)
        if status in _OK:
            # rows are keyed by step id (the parser name for every step but expanded group
            # steps, which share a parser): one group's reload never drops a sibling's rows
            rows = Path(out.rows_file) if out.rows_file and Path(out.rows_file).exists() else None
            if rows is not None or emits_rows(st):  # no rows file: the loader only removes old rows
                payload = _pending_payload(out, rows, started, timed_out, status, notes, case.dir)
                state_entry(key, _PENDING, list(notes))["pending"] = payload
                case.save_state("steps", steps_state)  # a crash from here on loads, not reruns
                queue_load(key, item, st, out, rows, started, timed_out, status, notes)
                return
            # a parser that never writes rows has none in the store: nothing to delete (a delete on
            # this connection while the loader thread writes could only conflict)
        settle(key, item, st, out, started, timed_out, status, notes, 0)

    def emits_rows(st) -> bool:
        """False for parsers that never write rows (``emits_rows = False``): no slot in the load order.
        A parser without the attribute, or an unknown one, counts as emitting rows (base.py)."""
        try:
            return bool(getattr(get_parser(st.parser), "emits_rows", True))
        except KeyError:
            return True

    def queue_load(key, item, st, out, rows, started, timed_out, status, notes) -> None:
        token = object()
        awaiting[key] = (token, (item, st, out, started, timed_out, status, notes))
        settled[key] = status  # dependants may start; the record waits for the rows
        arts[key] = out.artifacts
        superseded.discard(key)  # this load replaces any older one of the key
        submitted.add(key)
        loader.submit(key, rows, token)

    def loaded(res: LoadResult) -> None:
        """A load result from the loader thread: record its step (ignored if the step was queued
        again by an analyst answer meanwhile; the newer run's load replaces these rows)."""
        entry = awaiting.get(res.key)
        if entry is None or entry[0] is not res.token:
            return
        del awaiting[res.key]
        item, st, out, started, timed_out, status, notes = entry[1]
        rows_loaded = 0
        if res.error is not None:
            status = "failed"
            notes.append(f"row load failed: {res.error}")
        else:
            rows_loaded = res.rows
            if res.skipped:
                why = (f" ({res.surrogates} for an unpaired UTF-16 surrogate escape the store cannot hold)"
                       if res.surrogates else "")
                notes.append(f"{res.skipped} malformed row(s) skipped{why}")
        settle(res.key, item, st, out, started, timed_out, status, notes, rows_loaded)

    watched: dict = {}

    def settle(key, item, st, out: StepOutput, started, timed_out, status, notes, rows_loaded) -> None:
        if timed_out is not None:
            if status in _OK and rows_loaded:
                notes.append(f"timed out after {timed_out}s; loaded {rows_loaded} complete rows "
                             f"written before the timeout")
            else:
                status = "failed"
                notes.append(f"timeout after {timed_out}s")
        keep = []
        watch_all[key] = _watched(out)
        for path, name, size in watch_all[key]:  # antivirus may have taken a file since it was written
            if not _is_removed(path, size):
                keep.append((path, name, size))
                continue
            msg = QUARANTINE_NOTE.format(file=name)
            notes.append(msg)
            if status == "done":
                status = "partial"
            if activity is not None:
                try:
                    activity.event("examination", "output_removed", "system:pipeline", st.id,
                                   status="failed", evidence_id=item.evidence_id, message=msg,
                                   details={"path": path, "expected_size": size})
                except Exception as e:  # noqa: BLE001 - logging must never abort a run
                    activity.report_failure(e)
        watched[key] = keep
        # files the step itself could not read because antivirus blocked them (B1): the same
        # limitation, and the step runs again on the next run (``persist`` marks it)
        blocked_all[key] = sorted({str(b) for b in getattr(out, "blocked", None) or []})
        for name in blocked_all[key]:
            msg = QUARANTINE_NOTE.format(file=name)
            if msg not in notes:
                notes.append(msg)
            if status == "done":
                status = "partial"
            if activity is not None:
                try:
                    activity.event("examination", "output_removed", "system:pipeline", st.id,
                                   status="failed", evidence_id=item.evidence_id, message=msg,
                                   details={"file": name, "blocked_on_read": True})
                except Exception as e:  # noqa: BLE001 - logging must never abort a run
                    activity.report_failure(e)
        if status == "failed" and not any(str(n).strip() for n in notes):
            notes.append(_no_reason_note(f"parser {st.parser} returned status 'failed' with no "
                                         f"note (no exception, no exit code)"))
        verdict = None
        if status in _OK and st.parser == "media_hash":
            try:
                verdict = acquisition.apply_media_result(item, out.artifacts)
                notes.append(f"acquisition hashes: {verdict}")
                manifest.save(case.manifest_path)
            except Exception as e:  # noqa: BLE001
                notes.append(f"acquisition comparison failed: {type(e).__name__}: {e}")
        if status not in _OK and st.parser == "media_hash":
            note = acquisition.FAILED_NOTE
            if note not in item.notes:
                item.notes.append(note)
                try:
                    manifest.save(case.manifest_path)
                except Exception:  # noqa: BLE001
                    pass
        finished = _now()
        seq = None
        act = act_start(key, item, st)
        if act is not None:
            extra, tail = copy_tool_log(key, out)
            if status in _OK and st.parser == "hash":  # same shape as the CLI's intake hash record
                details = {"bytes": item.size, "sha256": out.artifacts.get("sha256"),
                           "md5": out.artifacts.get("md5"), "segments": 1 + len(item.segments)}
                if item.members:
                    details.update(segments=len(item.members), members=len(item.members),
                                   duplicates=len(out.artifacts.get("duplicates") or {}))
            else:
                details = {"rows_loaded": rows_loaded, "notes": notes, "timeout_s": step_timeout(st)}
                engine = out.artifacts.get("engine") if isinstance(out.artifacts, dict) else None
                if isinstance(engine, str):
                    details["engine"] = engine
                if verdict is not None:
                    details.update(acquisition_match=verdict, media_hashes=acquisition.media_hashes(item),
                                   acquisition_hashes=dict(item.acquisition_hashes),
                                   duration_s=out.artifacts.get("duration_s"))
            seq = act.finish(
                status, outputs=list(getattr(out, "outputs", None) or []) + extra,
                error=None if status in _OK else "; ".join(notes) or "failed",
                details=details, tail_text=tail, tool=out.tool, tool_version=out.tool_version,
                command=list(out.command))
        if status in _OK and st.parser == "hash":
            item.sha256 = out.artifacts.get("sha256", item.sha256)
            item.md5 = out.artifacts.get("md5", item.md5)
            if item.members:  # log source: identical members are parsed once
                item.duplicates = dict(out.artifacts.get("duplicates") or {})
            manifest.save(case.manifest_path)
            if activity is not None:  # the manifest now holds the new hashes: log the saved file
                activity.event("preservation", "artifact_written", "system:pipeline", "manifest",
                               evidence_id=item.evidence_id,
                               outputs=[describe_file(case.manifest_path, "json")],
                               message=f"manifest updated with {item.evidence_id} hashes")
            custody.record(
                "hash", tool=out.tool, tool_version=out.tool_version,
                args=([item.path.name, f"{len(item.members)} member file(s)"] if item.members
                      else [item.path.name, *(s.name for s in item.segments)]),
                input_sha256=item.sha256 or "",
                outputs=[f"sha256:{item.sha256}", f"md5:{item.md5}"],
                evidence_id=item.evidence_id, command=list(out.command),
                started_utc=started, finished_utc=finished, sha256=item.sha256, md5=item.md5,
                **seq_kw(seq))
        if verdict is not None:
            custody.record(
                "acquisition_verified", tool=out.tool, tool_version=out.tool_version,
                args=[item.path.name, st.id], input_sha256=item.sha256 or "",
                outputs=[f"match:{verdict}"], evidence_id=item.evidence_id, match=verdict,
                acquisition_hashes=dict(item.acquisition_hashes),
                media_hashes=acquisition.media_hashes(item), acquisition_log=item.acquisition_log,
                command=list(out.command), started_utc=started, finished_utc=finished, **seq_kw(seq))
        custody.record(
            "parse", tool=out.tool, tool_version=out.tool_version,
            args=[st.id, st.parser], input_sha256=item.sha256 or "",
            outputs=[str(out.rows_file)] if out.rows_file else [],
            evidence_id=item.evidence_id, step=st.id, status=status, command=list(out.command),
            started_utc=started, finished_utc=finished, **seq_kw(seq),
        )
        finish(key, status, notes, out.artifacts)

    def fail_unrun(key, item, st, note: str, started: str = "") -> None:
        watched.pop(key, None)
        act = act_start(key, item, st)  # a step that never signalled 'started' still gets a record
        seq = None if act is None else act.finish(
            "failed", error=note, details={"rows_loaded": 0, "notes": [note], "timeout_s": step_timeout(st)})
        custody.record("parse", tool=st.parser, args=[st.id, st.parser],
                       input_sha256=item.sha256 or "", evidence_id=item.evidence_id, step=st.id,
                       status="failed", command=[], started_utc=started or _now(),
                       finished_utc=_now(), error=note, **seq_kw(seq))
        finish(key, "failed", [note])

    def skip(key, st, note: str) -> None:
        watched.pop(key, None)
        if activity is not None:
            activity.event(phase_of(st), "step_finished", f"tool:{st.parser}", st.id, status="skipped",
                           evidence_id=key[0], message=note)
        finish(key, "skipped", [note])

    def step_timeout(st):
        """Per-step ``timeout_s`` from the playbook (None = no limit), else the global setting."""
        return settings.step_timeout_s if st.timeout_s == USE_SETTINGS else st.timeout_s

    def timed_out_rows(key, st, info) -> StepOutput | None:
        """A killed step that had written rows incrementally keeps its complete lines: the cut-off
        last line is dropped from rows.jsonl and the step is loaded as ``partial`` (None: nothing to
        keep, the step fails as before). The child never declared its files, so rows.jsonl and any
        *.log in the work dir are declared here (sha256 + md5); tool, version and command are the
        ones the step reported when it started (``describe``). Hash steps never take this path.
        Never raises."""
        if st.parser in ("hash", "media_hash"):
            return None
        work = case.work_dir / key[0] / key[1]
        rows = work / _ROWS
        try:
            n = _keep_complete_lines(rows)
        except Exception:  # noqa: BLE001 - an unreadable file just means the step failed
            return None
        if not n:
            return None
        outputs: list = []
        logs: list[Path] = []
        try:
            outputs.append(describe_file(rows, "jsonl", n))
            logs = sorted(p for p in work.glob("*.log") if p.is_file())
            outputs.extend(describe_file(p, "text") for p in logs)
        except Exception:  # noqa: BLE001
            pass
        info = info if isinstance(info, dict) else {}
        return StepOutput("partial", rows, {}, [], tool=str(info.get("tool") or st.parser),
                          tool_version=str(info.get("tool_version") or ""),
                          command=[str(c) for c in info.get("command") or []],
                          outputs=outputs, log_file=logs[0] if logs else None)

    def requeue(eid: str) -> None:
        """An answer made the parse steps of ``eid`` stale: drop their results (running ones are
        stopped) and queue them again with the item's new settings."""
        for key in order:
            if key[0] != eid or planned[key][1].parser not in _ANSWER_STEPS:
                continue
            item, st = planned[key]
            for r in list(running):
                if r[0] == key:
                    running.remove(r)
                    _stop(r[3])
                    r[4].close()
            ready[:] = [x for x in ready if x[0] != key]
            act = actions.pop(key, None)
            if act is not None:
                try:
                    act.finish("failed", error="superseded by an analyst answer; parsed again")
                except Exception:  # noqa: BLE001
                    pass
            records.pop(key, None)
            watched.pop(key, None)  # its files are rewritten by the rerun; the new run re-registers them
            watch_all.pop(key, None)
            blocked_all.pop(key, None)
            if key in submitted:  # its load may still be waiting: superseded unless the rerun loads
                superseded.add(key)
            settled.pop(key, None)
            awaiting.pop(key, None)  # a load still in flight is applied, then replaced by the rerun's
            arts.pop(key, None)
            for state, name in ((steps_state, "steps"), (art_state, "artifacts")):
                state.get(eid, {}).pop(st.id, None)
            step_keys[key] = _resume_key(item, st, settings, profiles_by_dir, case)
            todo[key] = (item, st)
        case.save_state("steps", steps_state)
        case.save_state("artifacts", art_state)

    def pickup() -> None:
        if answers is None:
            return
        try:
            stale = answers.poll()
        except Exception as e:  # noqa: BLE001 - an unreadable questions file never stops a run
            if activity is not None:
                activity.report_failure(e)
            return
        for eid in dict.fromkeys(stale):
            requeue(eid)

    mpctx = mp.get_context("spawn")
    workers = max(1, settings.workers)
    ready: list = []  # (key, item, st, ctx, module)
    # [key, item, st, proc, conn, spawned_at, run_started_at | None, started_utc, describe() info]
    running: list = []
    interrupted = "pipeline stopped before the step finished"

    def take_loads(wait: float = 0.0) -> None:
        """Record the steps whose loads finished (waiting up to ``wait`` s for the first one)."""
        res = loader.get(wait) if wait else None
        for r in ([res] if res is not None else []) + loader.poll():
            loaded(r)

    normal_exit = False
    try:
        # only steps that can write rows take a place in the load order (a long hash holds nothing up)
        loader = RowLoader(con, [k for k, (_i, st) in todo.items() if emits_rows(st)] + list(resumed),
                           settings=settings, tmp_dir=case.tmp_dir, db_path=case.db_path)
        if loader.setup_errors and activity is not None:
            try:
                activity.event("examination", "loader_settings", "system:pipeline", "loader",
                               status="failed", error="; ".join(loader.setup_errors))
            except Exception as e:  # noqa: BLE001 - logging must never abort a run
                activity.report_failure(e)
        for key, (item, st, pend) in resumed.items():
            out = _restore_output(pend, case.dir)
            queue_load(key, item, st, out, out.rows_file, pend.get("started") or "",
                       pend.get("timed_out"), pend.get("status", "done"), list(pend.get("notes") or []))
        while True:
            pickup()  # between scheduling waves (also once more after the last step finished)
            take_loads()
            if not (todo or ready or running or awaiting):
                break
            progressed = True
            while progressed:
                progressed = False
                for key in list(todo):
                    item, st = todo[key]
                    if key in blocked:  # its expand step's stale rows are still in the store
                        del todo[key]
                        skip(key, st, blocked[key])
                        progressed = True
                        continue
                    deps = [(key[0], n) for n in st.needs]
                    bad = [d for d in deps if d in settled and settled[d] not in _OK]
                    if bad:
                        del todo[key]
                        skip(key, st, f"dependency {bad[0][1]} {settled[bad[0]]}")
                        progressed = True
                        continue
                    if not all(d in settled for d in deps):
                        continue
                    if not all((key[0], n) in settled for n in st.after):
                        continue  # ordering only: any status of these steps will do
                    del todo[key]
                    progressed = True
                    if st.parser == "listing_check":  # the index may have been merged during this run
                        step_keys[key] = _resume_key(item, st, settings, profiles_by_dir, case)
                    if st.when and not getattr(item, st.when, None):
                        skip(key, st, f"{acquisition.CONDITION_NOTE}: {st.when}")
                        continue
                    if st.parser == "media_hash" and getattr(settings, "media_hash", "auto") == "off":
                        item.acquisition_match = "pending"
                        if acquisition.OFF_NOTE not in item.notes:
                            item.notes.append(acquisition.OFF_NOTE)
                        try:
                            manifest.save(case.manifest_path)
                        except Exception:  # noqa: BLE001
                            pass
                        skip(key, st, f"{acquisition.CONDITION_NOTE}: {acquisition.OFF_NOTE}")
                        continue
                    try:
                        parser = get_parser(st.parser)
                    except KeyError:
                        fail_unrun(key, item, st, f"unknown parser {st.parser}")
                        continue
                    work = case.work_dir / item.evidence_id / st.id
                    work.mkdir(parents=True, exist_ok=True)
                    (work / "index_part.csv").unlink(missing_ok=True)  # never merge a stale part
                    try:
                        (work / _ROWS).unlink(missing_ok=True)  # never load stale rows on a timeout
                    except OSError:  # a superseded load may still be reading it (answer re-queue)
                        pass
                    ctx = StepContext(case.dir, work, settings,
                                      {n: arts.get((key[0], n), {}) for n in st.needs},
                                      case.extracted_dir / (item.label or item.evidence_id),
                                      params=dict(getattr(st, "params", None) or {}),
                                      timeout_s=step_timeout(st),
                                      parsed_dir=case.parsed_dir / (item.label or item.evidence_id))
                    ready.append((key, item, st, ctx, type(parser).__module__))
            while ready and len(running) < workers:
                if ready[0][2].parser in _ANSWER_STEPS:
                    pickup()  # before each log_parse / evtx_parse starts
                    if not ready:
                        break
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
                running.append([key, item, st, proc, parent_conn, time.monotonic(), None, _now(), None])
            if not running:
                if not ready:
                    for key in list(todo):  # unsatisfiable (cycle)
                        item, st = todo.pop(key)
                        skip(key, st, "unresolvable dependencies")
                    if awaiting and not todo:  # only loads left: wait for one
                        take_loads(0.2)
                continue
            time.sleep(_POLL_S)
            for r in list(running):
                key, item, st, proc, conn, spawned, run_started, started_utc, _info = r
                msg = None
                eof = False

                def drain():
                    nonlocal msg, eof
                    try:
                        while msg is None and conn.poll():
                            m = conn.recv()
                            if m[0] == "started":
                                r[6] = time.monotonic()
                                r[8] = m[1]  # the step's tool / version / command, if it said
                                act_start(key, item, st)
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
                    partial = timed_out_rows(key, st, r[8])
                    if partial is not None:
                        complete(key, item, st, partial, started_utc, timed_out=limit)
                    else:
                        fail_unrun(key, item, st, f"timeout after {limit}s", started_utc)
                elif r[6] is None and time.monotonic() - spawned > _STARTUP_GUARD_S:
                    running.remove(r)
                    _stop(proc)
                    conn.close()
                    fail_unrun(key, item, st,
                               f"worker failed to start within {_STARTUP_GUARD_S}s", started_utc)
        normal_exit = True
    except BaseException as e:
        interrupted = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
        raise
    finally:
        for r in running:  # abnormal exit: never leave children behind
            try:
                _stop(r[3])
            except Exception:  # noqa: BLE001
                pass
        if loader is not None:  # abnormal exit: the running load rolls back, waiting ones are dropped
            try:
                loader.close(abandon=not normal_exit)
            except Exception:  # noqa: BLE001
                pass
        for act in actions.values():  # every start gets a finish (no-op if already finished)
            try:
                act.finish("interrupted", error=interrupted)
            except Exception:  # noqa: BLE001 - logging must never abort a run
                pass
    for k, w in watched.items():
        if k in records:
            records[k].watch = w
    return [records[k] for k in order]
