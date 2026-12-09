"""Windows evidence via dissect.target: plugin records -> event rows (dissect_windows) and
EVTX extraction for Hayabusa (dissect_evtx_extract, a separate early step)."""
from __future__ import annotations

import importlib.metadata
import ipaddress
import json
import math
import time
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.target import Target

from dfir.activity import declare_file
from dfir.eztools.catalog import ENGINE_KEYS, TOOLS, engine_for, engine_key_for_plugin
from dfir.intake.manifest import EvidenceItem
from dfir.pipeline.base import StepContext, StepOutput, register
from dfir.store.artifacts import copy_hashed, stat_times, write_index_part
from dfir.timestamps import is_unset_timestamp

_USER_KEYS = ("username", "user", "user_id", "ut_user", "requested_by_user")
_REF_KEYS = ("record_id", "offset", "usn", "segment", "order", "index")
_IP_KEYS = ("remote_ip", "ut_addr", "ut_host")
# Dissect's MACB aggregation: one row per distinct (path, timestamp) with a macb flag string over
# $SI/$FN, instead of up to 8 rows per file name.
PLUGIN_KWARGS: dict[str, dict] = {"mft.records": {"macb": True}}
_PATH_KEYS = ("path", "target_path", "filename", "source")  # source: only a file path (_path_source)
_MSG_SKIP = {"hostname", "domain"}
_MAX_MSG_FIELDS = 8
_EVTX_DIRS = ("sysvol/windows/system32/winevt/logs", "c:/windows/system32/winevt/logs")
_FLUSH_S = 1.0  # rows reach the file at least this often (kept if the step is killed on timeout)


def _json_safe(v):
    if v is None or isinstance(v, (bool, str)):
        return v
    if isinstance(v, int):
        return int(v)
    if isinstance(v, float):
        return v if math.isfinite(v) else str(v)
    if isinstance(v, datetime):
        return v.isoformat()
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v).hex()
    if isinstance(v, dict):
        return {str(k): _json_safe(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set, frozenset)):
        return [_json_safe(x) for x in v]
    return str(v)


def _utc(dt: datetime) -> tuple[str | None, str | None]:
    """(ISO UTC, source zone); (None, None) for an unset timestamp (FILETIME 0, Unix epoch 0)."""
    if is_unset_timestamp(dt):
        return None, None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat(), "UTC"
    return dt.astimezone(timezone.utc).isoformat(), str(dt.tzinfo)


def _first(rec: dict, keys):
    for k in keys:
        v = rec.get(k)
        if v not in (None, ""):
            return v
    return None


def _path_source(rec: dict) -> str | None:
    """``source`` only when it names a file (contains a separator): usnjrnl's ``source`` is a flag
    string. flow.record path fields are not ``str``, so the value is compared as text."""
    s = rec.get("source")
    if s is None:
        return None
    s = str(s)
    return s if ("/" in s or "\\" in s) else None


def _object_path(rec: dict):
    for k in _PATH_KEYS:
        v = _path_source(rec) if k == "source" else rec.get(k)
        if v not in (None, ""):
            return v
    return None


def _source_file(rec: dict):
    """The artifact file a record came from. Dissect sets ``_source`` to the image path on every
    record, so it is only the fallback after the record's own file fields."""
    return (_first(rec, ("source_log", "regf_hive_path")) or _path_source(rec)
            or _first(rec, ("path", "_source")) or "")


def _int_or_none(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def record_to_row(rec: dict, plugin: str, evidence_id: str, host: str) -> dict:
    """Pure conversion of one dissect record (as a dict) to a store event row."""
    ts = rec.get("ts")
    if isinstance(ts, str):  # e.g. records round-tripped through JSON
        try:
            ts = datetime.fromisoformat(ts)
        except ValueError:
            ts = None
    if not isinstance(ts, datetime):  # the first set datetime field, else the first unset one
        found = [v for k, v in rec.items() if not k.startswith("_") and isinstance(v, datetime)]
        ts = next((v for v in found if not is_unset_timestamp(v)), found[0] if found else None)
    ts_utc, tz = _utc(ts) if ts is not None else (None, None)
    ts_raw = ts.isoformat() if ts is not None and ts_utc is None else None  # "not set": kept as found

    user = _first(rec, _USER_KEYS)
    obj = _object_path(rec)
    msg_field = rec.get("message")
    if isinstance(msg_field, str) and msg_field:
        svc, spid = _first(rec, ("service", "syslog_identifier")), _first(rec, ("pid", "syslog_pid"))
        prefix = ""
        if svc is not None:
            prefix = f"{svc}[{spid}]: " if spid is not None else f"{svc}: "
        message = f"{plugin}: {prefix}{msg_field}"
    else:
        shown = [(k, v) for k, v in rec.items()
                 if not k.startswith("_") and v is not None and k not in _MSG_SKIP]
        message = f"{plugin}: " + " ".join(
            f"{k}={_json_safe(v)}" for k, v in shown[:_MAX_MSG_FIELDS])
    extra = {k: _json_safe(v) for k, v in rec.items()
             if not k.startswith("_") or k == "_source"}
    if ts_raw is not None:
        extra["ts_raw"] = ts_raw
    src = _source_file(rec)
    ref = ""
    for k in _REF_KEYS:
        v = rec.get(k)
        if v is not None and v != "":
            ref = v
            break
    src_ip = None
    for k in _IP_KEYS:
        v = rec.get(k)
        if v in (None, ""):
            continue
        try:
            ipaddress.ip_address(str(v))
        except ValueError:
            continue
        src_ip = str(v)
        break
    return {
        "kind": "event",
        "ts_utc": ts_utc,
        "ts_source_tz": tz,
        "host": host,
        "artifact": plugin,
        "event_type": plugin,
        "user": None if user is None else str(user),
        "process": rec.get("name") if plugin == "prefetch" and rec.get("name") else None,
        "pid": _int_or_none(rec.get("pid")),
        "parent_process": None,
        "src_ip": src_ip,
        "dst_ip": None,
        "object_path": None if obj is None else str(obj),
        "action": None,
        "message": message,
        "extra": extra,
        "raw_ref": f"{evidence_id}:{plugin}:{src}#{ref}",
        "source_file": str(src) if src else None,
    }


def _call_plugin(target, name: str):
    p, func = target.get_function(name)
    if isinstance(func, property):
        return func.__get__(p)
    return func(**PLUGIN_KWARGS.get(name, {}))


def _safe_name(raw: str, dest: Path, used: set[str]) -> str | None:
    """Final path component only; None if unsafe. Case-insensitive collisions get a suffix."""
    name = PureWindowsPath(str(raw).replace("/", "\\")).name
    if name in ("", ".", "..") or "\x00" in name or ":" in name:
        return None
    cand, i = name, 1
    while cand.lower() in used:
        cand = f"{Path(name).stem}_{i}{Path(name).suffix}"
        i += 1
    if (dest / cand).resolve().parent != dest.resolve():
        return None
    used.add(cand.lower())
    return cand


def _extract_evtx(target, dest: Path, notes: list[str], written: list[Path] | None = None,
                  index: list[dict] | None = None, base: Path | None = None) -> int:
    dest.mkdir(parents=True, exist_ok=True)
    n = 0
    used: set[str] = set()
    for d in _EVTX_DIRS:
        try:
            logs = target.fs.path(d)
            if not logs.is_dir():
                continue
            for f in logs.iterdir():
                if f.suffix.lower() != ".evtx":
                    continue
                try:
                    name = _safe_name(f.name, dest, used)
                    if name is None:
                        notes.append(f"evtx {f.name!r} skipped: unsafe file name")
                        continue
                    sha, size, md5 = copy_hashed(f, dest / name)
                    n += 1
                    if written is not None:
                        written.append(dest / name)
                    if index is not None:
                        index.append({
                            "path_in_image": "C:/Windows/System32/winevt/Logs/" + str(f.name),
                            "extracted_path": _rel(dest / name, base), "size_bytes": size,
                            "sha256": sha, "md5": md5, **stat_times(f), "status": "done", "reason": "",
                            "step": "dissect_evtx_extract"})
                except Exception as e:  # one unreadable log must not stop the rest
                    notes.append(f"evtx {f.name} not copied: {e}")
                    if index is not None:
                        index.append({"path_in_image": "C:/Windows/System32/winevt/Logs/" + str(f.name),
                                      "extracted_path": "", "status": "failed", "reason": str(e),
                                      "step": "dissect_evtx_extract"})
            break
        except Exception as e:
            notes.append(f"evtx dir {d} unreadable: {e}")
    if n == 0:
        notes.append("no evtx logs found under winevt/logs")
    return n


def _rel(p: Path, base: Path | None) -> str:
    """Path as stored in the index: relative to the case folder (posix) when inside it."""
    try:
        return p.relative_to(base).as_posix() if base else str(p)
    except ValueError:
        return str(p)


def _version() -> str:
    try:
        return importlib.metadata.version("dissect.target")
    except Exception:
        return ""


def _close_all(holder: list) -> None:
    for t in holder:
        # dissect's Target.__getattr__ resolves unknown names as plugin
        # functions and raises PluginNotFoundError (not AttributeError),
        # so the lookup itself must be guarded, not only the call.
        try:
            close = getattr(t, "close", None)
            if callable(close):
                close()
        except Exception:
            pass


def _open_target(item: EvidenceItem, holder: list, command: list[str],
                 accept: frozenset[str], what: str):
    """Open the image as a dissect Target whose OS is in ``accept``; return (target, host, None)
    or (None, None, failure)."""
    tool, version = "dissect.target", _version()
    try:
        target = Target.open(item.path)
    except Exception as e:
        return None, None, StepOutput("failed", notes=[f"could not open image: {e}"],
                                      tool=tool, tool_version=version, command=command)
    holder.append(target)
    os_name = str(getattr(target, "os", "") or "")
    if os_name not in accept:
        return None, None, StepOutput(
            "failed", notes=[f"OS detected: {os_name}; this step supports {what} only"],
            tool=tool, tool_version=version, command=command)
    try:
        host = str(target.hostname or "") or item.evidence_id
    except Exception:
        host = item.evidence_id
    return target, host, None


def _open_windows(item: EvidenceItem, holder: list, command: list[str]):
    return _open_target(item, holder, command, frozenset({"windows"}), "windows")


@register
class DissectEvtxExtract:
    """Copy the Windows event logs out of the image (runs early and on its own, so a
    slow or crashing artifact plugin cannot cost Hayabusa its input)."""

    name = "dissect_evtx_extract"
    emits_rows = False  # never writes rows.jsonl: takes no slot in the loader's order

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        holder: list = []
        command = ["dissect.target", "Target.open", str(item.path),
                   "copy", "windows/system32/winevt/logs/*.evtx"]
        try:
            target, host, failure = _open_windows(item, holder, command)
            if failure is not None:
                return failure
            notes: list[str] = []
            extract_dir = ctx.extract_dir or ctx.work_dir / "extracted"
            evtx_dir = extract_dir / "C" / "Windows" / "System32" / "winevt" / "Logs"
            written: list[Path] = []
            index: list[dict] = []
            try:
                n = _extract_evtx(target, evtx_dir, notes, written, index, ctx.case_dir)
            except Exception as e:
                evtx_dir.mkdir(parents=True, exist_ok=True)
                n = 0
                notes.append(f"evtx extraction failed: {e}")
            part = ctx.work_dir / "index_part.csv"  # the runner merges it into _index.csv
            write_index_part(part, index)
            return StepOutput("done" if n else "failed", None,
                              {"evtx_dir": str(evtx_dir), "host": host, "count": n}, notes,
                              tool="dissect.target", tool_version=_version(), command=command,
                              outputs=[declare_file(p, "evtx") for p in written]
                              + [declare_file(part, "csv")])
        finally:
            _close_all(holder)


def _all_plugins(ctx: StepContext, setting: str = "dissect_plugin_groups") -> list[str]:
    """The step's plugin group (playbook params); without one, every plugin configured in the
    ``setting`` mapping, in order."""
    plugins = (ctx.params or {}).get("plugins")
    if plugins:
        return list(plugins)
    return list(dict.fromkeys(p for group in getattr(ctx.settings, setting).values() for p in group))


def _ez_step_registered(step: str | None) -> bool:
    """Is the EZ pipeline step a registered parser? (An EZ tool whose step does not exist yet keeps
    its artifacts with Dissect, so nothing goes unparsed.)"""
    if not step:
        return False
    from dfir.pipeline.base import _REGISTRY
    if step not in _REGISTRY:
        try:
            import dfir.parsers  # noqa: F401 - registers the built-in steps
        except Exception:  # noqa: BLE001
            return False
    return step in _REGISTRY


def _split_owned(plugins: list[str], settings) -> tuple[list[str], dict[str, tuple[str, list[str]]]]:
    """(plugins Dissect runs, {artifact key: (EZ step, its plugins)}) for ``settings.artifact_engine``:
    a plugin whose key's engine is ``ez`` is parsed by that key's EZ step instead (``both``: by both)."""
    kept: list[str] = []
    owned: dict[str, tuple[str, list[str]]] = {}
    for p in plugins:
        key = engine_key_for_plugin(p)
        if key is not None and engine_for(key, settings) == "ez":
            step = TOOLS[ENGINE_KEYS[key][0]].step
            if _ez_step_registered(step):
                owned.setdefault(key, (step, []))[1].append(p)
                continue
        kept.append(p)
    return kept, owned


def _owned_notes(owned: dict[str, tuple[str, list[str]]]) -> list[str]:
    return [f"{', '.join(ps)} parsed by step {step} (artifact_engine {key}: ez)"
            for key, (step, ps) in owned.items()]


def _plugins(ctx: StepContext, setting: str = "dissect_plugin_groups", ez_handover: bool = True
             ) -> list[str]:
    """The plugins this step runs: its group, minus those the EZ steps own when ``ez_handover``
    (Windows groups only: the EZ tools never parse a Linux image)."""
    plugins = _all_plugins(ctx, setting)
    return _split_owned(plugins, ctx.settings)[0] if ez_handover else plugins


class _UnsplitCommands:
    """B2: flow.record's ``command`` field type splits its value with ``shlex.split`` while Dissect
    builds the record INSIDE the plugin's generator (e.g. RunKeyRecord in runkeys), so one value with
    unbalanced quotes raised there and ended the plugin. While active (only inside the step process,
    for the duration of the parse), a value that cannot be split is kept whole as the executable with
    no arguments, as ``command._split`` would return it, and counted. Restored on exit."""

    def __init__(self) -> None:
        self.count = 0
        self._cls = None
        self._orig = None

    def __enter__(self):
        try:
            from flow.record.fieldtypes import command
        except Exception:  # noqa: BLE001 - nothing to patch
            return self
        orig = command.__dict__.get("_split")
        if orig is None:
            return self
        guard = self

        def _split(cmd, value):
            try:
                return orig(cmd, value)
            except ValueError:  # shlex: "No closing quotation" / "No escaped character"
                guard.count += 1
                return cmd._path_type(value), []

        self._cls, self._orig = command, orig
        command._split = _split
        return self

    def __exit__(self, *exc) -> None:
        if self._cls is not None:
            self._cls._split = self._orig


def _oneline(e: BaseException) -> str:
    return " ".join(str(e).split()) or type(e).__name__


def _run_plugin(target, plugin: str, evidence_id: str, host: str, out, notes: list[str]):
    """Write one plugin's rows; return (rows written, state, reason) for the plugin log.

    A record that cannot be converted or written is counted and skipped; the plugin goes on.
    An exception from Dissect's own record iterator ends it (a generator that raised is finished
    and cannot be resumed): the rows before it are kept, the rest of that plugin is lost.
    State ``unsupported``: Dissect raised UnsupportedPluginError before any record (the artifact is
    not on this image), from ``Target.get_function`` or from the iterator's first step; the note is
    ``<plugin>: not present on this image`` and it is not a problem of the step."""
    n = bad = 0
    first: BaseException | None = None
    last_flush = time.monotonic()
    try:
        it = iter(_call_plugin(target, plugin))
    except Exception as e:
        if isinstance(e, UnsupportedPluginError):  # the artifact is not on this image: a note
            notes.append(_not_present(plugin))
            return 0, "unsupported", _oneline(e)
        notes.append(f"plugin {plugin} skipped: {e}")
        return 0, "skipped", _oneline(e)
    died: BaseException | None = None
    while True:
        try:
            rec = next(it)
        except StopIteration:
            break
        except Exception as e:
            died = e
            break
        try:
            row = record_to_row(rec._asdict() if hasattr(rec, "_asdict") else dict(rec),
                                plugin, evidence_id, host)
            out.write(json.dumps(row, ensure_ascii=True) + "\n")
            n += 1
        except Exception as e:  # one bad record must not cost the plugin's other records
            bad += 1
            first = first or e
            continue
        if time.monotonic() - last_flush >= _FLUSH_S:
            out.flush()
            last_flush = time.monotonic()
    out.flush()
    state, reason = "ok", "-"
    if bad:
        skip_note = f"{plugin}: {bad} record(s) skipped ({type(first).__name__}: {_oneline(first)})"
        notes.append(skip_note)
        state, reason = "records_skipped", skip_note.split(": ", 1)[1]
    if died is not None:
        if n or bad:
            where = f"after {n} records" if n else "before any row was written"
            notes.append(f"plugin {plugin} stopped {where}: {died}; the remaining records "
                         f"of this plugin are lost (Dissect's record iterator ended)")
            state = "stopped"
        elif isinstance(died, UnsupportedPluginError):
            notes.append(_not_present(plugin))
            state = "unsupported"
        else:
            notes.append(f"plugin {plugin} skipped: {died}")
            state = "skipped"
        reason = _oneline(died)
    return n, state, reason


def _not_present(plugin: str) -> str:
    return f"{plugin}: not present on this image"


# plugin states that are not a problem: ran (any number of records), or artifact not on the image
_FINE = frozenset({"ok", "unsupported"})


def _run_plugins(target, plugins: list[str], evidence_id: str, host: str, out, plog
                 ) -> tuple[int, list[str], list[str]]:
    """Run ``plugins`` in order into ``out`` (one log line each in ``plog``); (rows, states, notes).
    Shared by the dissect_<group> steps and the EZ steps' Dissect fallback."""
    notes: list[str] = []
    total = 0
    states: list[str] = []
    with _UnsplitCommands() as unsplit:
        for plugin in plugins:
            before = unsplit.count
            n, state, reason = _run_plugin(target, plugin, evidence_id, host, out, notes)
            if unsplit.count > before:  # values kept whole: the records are all there
                notes.append(f"{plugin}: {unsplit.count - before} command value(s) not split "
                             f"(unbalanced quotes)")
            states.append(state)
            total += n
            plog.write(f"plugin={plugin} records={n} status={state} reason={reason}\n")
            plog.flush()
    return total, states, notes


def plugins_status(total: int, states: list[str], plugins: list[str], notes: list[str]
                   ) -> tuple[str, list[str]]:
    """The step status for a plugin run: ``done`` with a "no data" note when Dissect says none of the
    artifacts exist on the image or the plugins ran and found nothing, ``failed`` with no rows after
    a real error, else ``partial`` when any plugin was not fully read, else ``done``."""
    # B2: an unsupported plugin (artifact not on this image) is a note, never a problem; only
    # real errors (skipped / stopped / records skipped) make the step partial, or failed at 0
    problems = any(s not in _FINE for s in states)
    if total == 0 and states and all(s == "unsupported" for s in states):
        # Dissect says none of the group's artifacts exist on this image: nothing failed
        return "done", [f"no data: {', '.join(plugins)} not present on this image"]
    if total == 0 and not problems:
        # B3: the plugins ran and found nothing (e.g. no Defender quarantine on the image)
        empty = [p for p, s in zip(plugins, states) if s == "ok"]
        return "done", [*notes, f"no data: {', '.join(empty)} returned no records"]
    if total == 0:
        return "failed", notes
    return ("partial" if problems else "done"), notes


def owned_plugins(plugins: list[str], settings) -> dict[str, str]:
    """{plugin: EZ step that parses it instead} for this group under ``settings`` (the effective
    hand-over: engine ``ez`` and the step registered). The runner keys group results on it."""
    return {p: step for _key, (step, ps) in _split_owned(list(plugins), settings)[1].items() for p in ps}


@register
class DissectWindows:
    """Record plugins of one group (``ctx.params["plugins"]``, set by the playbook's per-group
    expansion) -> event rows. Each group step opens the image itself (steps are processes)."""

    name = "dissect_windows"
    groups_setting = "dissect_plugin_groups"
    os_accept: frozenset[str] = frozenset({"windows"})
    os_what = "windows"
    ez_handover = True  # plugins whose artifact_engine is ez go to the EZ steps (Windows only)

    def describe(self, item: EvidenceItem, ctx: StepContext) -> dict:
        """Tool, version and command of this step, known before it runs (the runner records them
        for a step it has to kill on timeout)."""
        return {"tool": "dissect.target", "tool_version": _version(),
                "command": ["dissect.target", "Target.open", str(item.path),
                            "plugins=" + ",".join(_plugins(ctx, self.groups_setting, self.ez_handover))]}

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        holder: list = []
        try:
            return self._run(item, ctx, holder)
        finally:
            _close_all(holder)

    def _run(self, item: EvidenceItem, ctx: StepContext, holder: list) -> StepOutput:
        info = self.describe(item, ctx)
        version, tool, command = info["tool_version"], info["tool"], info["command"]
        plugins = _all_plugins(ctx, self.groups_setting)
        owned: dict[str, tuple[str, list[str]]] = {}
        if self.ez_handover:
            plugins, owned = _split_owned(plugins, ctx.settings)
        owned_notes = _owned_notes(owned)
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        rows_file = ctx.work_dir / "rows.jsonl"
        plugin_log = ctx.work_dir / "dissect.log"  # one line per plugin

        def log_owned(plog) -> None:
            for key, (_step, ps) in owned.items():
                for p in ps:
                    plog.write(f"plugin={p} records=0 status=owned_by_ez reason=artifact_engine {key}: ez\n")

        if owned and not plugins:  # every plugin of the group is parsed by an EZ step: the image is not opened
            rows_file.write_text("", encoding="utf-8")
            with plugin_log.open("w", encoding="utf-8", errors="replace", newline="\n") as plog:
                log_owned(plog)
            return StepOutput("done", rows_file, {}, owned_notes, tool=tool, tool_version=version,
                              command=command,
                              outputs=[declare_file(rows_file, "jsonl", rows=0),
                                       declare_file(plugin_log, "text")],
                              log_file=plugin_log)

        target, host, failure = _open_target(item, holder, command, self.os_accept, self.os_what)
        if failure is not None:
            failure.notes = [*owned_notes, *failure.notes]
            return failure

        # rows are written and flushed as they come, so a step killed on timeout keeps them
        with rows_file.open("w", encoding="utf-8", newline="\n") as out, \
                plugin_log.open("w", encoding="utf-8", errors="replace", newline="\n") as plog:
            log_owned(plog)
            total, states, notes = _run_plugins(target, plugins, item.evidence_id, host, out, plog)
        status, notes = plugins_status(total, states, plugins, notes)
        notes = [*owned_notes, *notes]
        return StepOutput(status, rows_file, {"host": host}, notes,
                          tool=tool, tool_version=version, command=command,
                          outputs=[declare_file(rows_file, "jsonl", rows=total),
                                   declare_file(plugin_log, "text")],
                          log_file=plugin_log)
