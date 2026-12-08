"""Memory images (Volatility 3): the ``memory_info`` step and the per-group ``volatility`` steps.

``memory_info`` runs ``windows.info.Info`` once, before the parallel plugin steps: it finds the
kernel and gets its symbol table (downloaded from the Microsoft symbol server unless offline, then
cached by Volatility), writes one ``memory.info`` event (flushed first, with the fallback host)
and then reads the host name from the first ``COMPUTERNAME`` environment variable
(``windows.envars.Envars``, stopped as soon as it is found); the row is then rewritten with it.

``volatility`` runs the plugins of one ``settings.memory_plugin_groups`` group (playbook params)
and maps each plugin row to an event row (``vol_row``; ``malfind`` rows are detections).

Symbols: the backend gets ``[settings.volatility_symbols_dir]`` (when set) as extra symbol
directory, searched before Volatility's own. With internet access Volatility writes the symbol
tables it downloads into the first writable symbol directory, i.e. into ``volatility_symbols_dir``
when it is set. ``volatility_offline`` stops every download.

The backend (``settings.volatility_backend``, default ``dfir.parsers.vol_backend:run_plugin``) is
loaded per step, so ``volatility3`` is only imported inside a running memory step. Every failure
is a limitation (step ``failed`` / ``partial`` with a note); neither parser raises.
"""
from __future__ import annotations

import contextlib
import importlib.metadata
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from dfir.activity import declare_file
from dfir.intake.manifest import EvidenceItem
from dfir.parsers.dissect_windows import _int_or_none, _json_safe
from dfir.parsers.vol_backend import VolError, load_backend
from dfir.pipeline.base import StepContext, StepOutput, register

INFO_PLUGIN = "windows.info.Info"
ENVARS_PLUGIN = "windows.envars.Envars"
ENVARS_MAX_S = 120.0  # memory_info stops looking for COMPUTERNAME after this long

SYMBOLS_LIMITATION = (
    "Volatility could not load Windows kernel symbols for this image ({why}). Put a Volatility 3 "
    "Windows symbol pack (windows.zip) in {where}, or re-run once with internet access.")
NO_KERNEL_LIMITATION = (
    "no Windows kernel found in this memory image (not Windows, or an unsupported format; "
    "Linux/macOS memory needs symbol tables built for that kernel and is not supported yet)")
MISSING_LIMITATION = "volatility3 is not available ({detail}): run dfir doctor --fix"

MALFIND_RULE = ("memory.malfind", "Injected code candidate (malfind)", ["T1055"])

_MAX_MSG_FIELDS = 8
_OFFSET_KEYS = ("Offset(V)", "Offset(P)", "Offset", "Hive Offset", "Start VPN")
_HEX_KEYS = frozenset(_OFFSET_KEYS) | {"End VPN", "Base", "Size", "HandleValue",
                                        "GrantedAccess"}
_NO_REMOTE = frozenset({"", "*", "0.0.0.0", "::"})  # netscan ForeignAddr of listening sockets
_PROCESS_PLUGINS = ("pslist", "psscan", "pstree")

# short name -> columns: ts, pid (bool), process, object_path, src_ip, dst_ip, action, message-first
_MAPPINGS: dict[str, dict] = {
    "pslist": {"ts": "CreateTime", "process": ("ImageFileName",)},
    "psscan": {"ts": "CreateTime", "process": ("ImageFileName",)},
    "pstree": {"ts": "CreateTime", "process": ("ImageFileName",), "path": ("Path",)},
    "cmdline": {"process": ("Process",), "first": ("PID", "Process", "Args")},
    "netscan": {"ts": "Created", "process": ("Owner",), "src": "LocalAddr", "dst": "ForeignAddr",
                "action": "State"},
    "dlllist": {"ts": "LoadTime", "process": ("Process",), "path": ("Path",)},
    "malfind": {"process": ("Process",), "action": "Protection"},
    "svcscan": {"path": ("Binary",), "action": "State",
                "first": ("Name", "Display", "Start", "State", "Binary")},
    "handles": {"process": ("Process",), "path": ("Name",), "action": "Type"},
    "hivelist": {"pid": False, "path": ("FileFullPath",)},
    "userassist": {"ts": "Last Updated", "pid": False, "path": ("Name",)},
    "info": {"ts": "SystemTime", "pid": False},
}
_FALLBACK = {"process": ("Process", "ImageFileName", "Owner"), "path": ("Path", "Name")}


# ---------------------------------------------------------------------------- row mapping

def short_name(plugin: str) -> str:
    """``"windows.pslist.PsList"`` -> ``"pslist"`` (second-to-last dotted part, lower-case)."""
    parts = str(plugin).split(".")
    return (parts[-2] if len(parts) >= 2 else parts[-1]).lower()


def _utc(v) -> datetime | None:
    """A datetime (or an ISO-like string, as windows.info gives SystemTime) -> aware UTC."""
    if isinstance(v, str):
        try:
            v = datetime.fromisoformat(v.strip())
        except ValueError:
            return None
    if not isinstance(v, datetime):
        return None
    if v.tzinfo is None or v.tzinfo.utcoffset(v) is None:
        v = v.replace(tzinfo=timezone.utc)
    try:
        return v.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None


def _ts(v) -> str | None:
    """A datetime (or an ISO-like string) -> ISO-8601 UTC."""
    u = _utc(v)
    return None if u is None else u.isoformat()


def _parent(values: dict, names: dict[int, tuple[str, datetime | None]]) -> str | None:
    """The name of the process remembered under PPID, only when it was created no later than
    this one: Windows reuses PIDs and psscan reports exited processes, so a PID seen earlier
    may belong to a newer, unrelated process. Unknown creation times give None (PPID stays in
    ``extra``)."""
    ppid = _int_or_none(values.get("PPID"))
    cand = names.get(ppid) if ppid is not None else None
    if cand is None:
        return None
    name, parent_ct = cand
    child_ct = _utc(values.get("CreateTime"))
    if parent_ct is None or child_ct is None or parent_ct > child_ct:
        return None
    return name


def _first(values: dict, keys) -> object:
    for k in keys:
        v = values.get(k)
        if v not in (None, ""):
            return v
    return None


def _str(v) -> str | None:
    return None if v in (None, "") else str(v)


def _remote(v) -> str | None:
    """A foreign address, or None for a listening socket's wildcard (the value stays in extra)."""
    s = _str(v)
    return None if s is None or s.strip() in _NO_REMOTE else s


def _msg_value(k: str, v) -> object:
    if k in _HEX_KEYS and isinstance(v, int) and not isinstance(v, bool):
        return hex(v)
    return _json_safe(v)


def _message(short: str, values: dict, first: tuple) -> str:
    order = [k for k in first if k in values] + [k for k in values if k not in first]
    shown = [(k, values[k]) for k in order if values[k] is not None][:_MAX_MSG_FIELDS]
    return f"{short}: " + " ".join(f"{k}={_msg_value(k, v)}" for k, v in shown)


def _offset(values: dict) -> str:
    for k in _OFFSET_KEYS:
        v = values.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            return hex(v)
        if v not in (None, ""):
            return str(v)
    return ""


def _is_mz(hexdump) -> bool:
    """Hexdump starts with the PE magic: "4d 5a ..." / "4d5a..." or a bytes repr "b'MZ..."."""
    if hexdump is None:
        return False
    s = str(hexdump).strip().lower()
    if s.startswith(("b'mz", 'b"mz')):
        return True
    return "".join(s.split())[:4] == "4d5a"


def vol_row(plugin: str, values: dict, evidence_id: str, host: str, seq: int, depth: int = 0,
            names: dict[int, tuple[str, datetime | None]] | None = None,
            source_file: str | None = None) -> dict:
    """Pure: one Volatility row -> one event row (a detection row for ``malfind``).

    ``names``: PID -> (process name, CreateTime) of the processes seen so far, for
    ``parent_process`` (see ``_parent``)."""
    short = short_name(plugin)
    m = _MAPPINGS.get(short)
    art = "memory." + short
    if m is None:  # fallback: unknown plugin
        m = _FALLBACK
        ts = next((v for v in values.values() if isinstance(v, datetime)), None)
    else:
        ts = values.get(m["ts"]) if m.get("ts") else None
    parent = _parent(values, names) if short in _PROCESS_PLUGINS and names else None
    extra = {str(k): _json_safe(v) for k, v in values.items()}
    if depth > 0:
        extra["depth"] = depth
    row = {
        "kind": "event",
        "ts_utc": _ts(ts),
        "ts_source_tz": "UTC",
        "host": host,
        "artifact": art,
        "event_type": art,
        "user": None,
        "process": _str(_first(values, m.get("process", ()))),
        "pid": _int_or_none(values.get("PID")) if m.get("pid", True) else None,
        "parent_process": parent,
        "src_ip": _str(values.get(m["src"])) if m.get("src") else None,
        "dst_ip": _remote(values.get(m["dst"])) if m.get("dst") else None,
        "object_path": _str(_first(values, m.get("path", ()))),
        "action": _str(values.get(m["action"])) if m.get("action") else None,
        "message": _message(short, values, m.get("first", ())),
        "extra": extra,
        "raw_ref": f"{evidence_id}:{art}:{_offset(values)}#{seq}",
        "source_file": source_file,
    }
    if short != "malfind":
        return row
    rule_id, rule_name, mitre = MALFIND_RULE
    row.pop("kind")
    return {"kind": "detection", "rule_id": rule_id, "rule_name": rule_name,
            "severity": "high" if _is_mz(values.get("Hexdump")) else "medium",
            "mitre": list(mitre), "event": row}


# ---------------------------------------------------------------------------- shared helpers

def limitation(err: VolError, settings) -> str | None:
    """The analyst-facing text of a limitation (symbols / no_kernel / missing), else None."""
    if err.reason == "symbols":
        why = ("offline mode is on" if settings.volatility_offline
               else "the Microsoft symbol server could not be reached")
        where = (str(settings.volatility_symbols_dir) if settings.volatility_symbols_dir
                 else "a folder set as volatility_symbols_dir in settings")
        return SYMBOLS_LIMITATION.format(why=why, where=where)
    if err.reason == "no_kernel":
        return NO_KERNEL_LIMITATION
    if err.reason == "missing":
        return MISSING_LIMITATION.format(detail=err.detail or "unknown error")
    return None


def _version() -> str:
    try:
        return importlib.metadata.version("volatility3")
    except Exception:
        return ""


def _symbol_dirs(settings) -> list[Path]:
    return [Path(settings.volatility_symbols_dir)] if settings.volatility_symbols_dir else []


def _command(item: EvidenceItem, settings, plugins: list[str]) -> list[str]:
    cmd = ["volatility3", "run_plugin", str(item.path), "plugins=" + ",".join(plugins),
           f"offline={'true' if settings.volatility_offline else 'false'}"]
    if settings.volatility_symbols_dir:
        cmd.append(f"symbols={settings.volatility_symbols_dir}")
    if settings.volatility_backend != "dfir.parsers.vol_backend:run_plugin":
        cmd.append(f"backend={settings.volatility_backend}")
    return cmd


@contextlib.contextmanager
def _plugin_rows(backend, item: EvidenceItem, plugin: str, settings, log_path: Path):
    """The backend's row iterator for one plugin, closed on exit (stops the worker early)."""
    gen = backend(item.path, plugin, symbol_dirs=_symbol_dirs(settings),
                  offline=bool(settings.volatility_offline), log_path=log_path)
    try:
        yield gen
    finally:
        close = getattr(gen, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass


def _as_vol_error(e: BaseException) -> VolError:
    if isinstance(e, VolError):
        return e
    return VolError("plugin", f"{type(e).__name__}: {e}" if str(e) else type(e).__name__)


def _error_note(plugin: str, err: VolError, rows: int, settings) -> str:
    text = limitation(err, settings) if rows == 0 else None
    if text:
        return text
    if rows:
        return (f"plugin {plugin} failed after {rows} rows ({err}); the rest of its output "
                f"is lost")
    return f"plugin {plugin} failed ({err})"


def _start_logs(work: Path) -> tuple[Path, Path]:
    work.mkdir(parents=True, exist_ok=True)
    framework_log = work / "volatility_framework.log"  # Volatility's own messages (backend)
    framework_log.write_text("", encoding="utf-8")  # this run only (the backend appends)
    return work / "volatility.log", framework_log


def _declared(*files: tuple[Path, str, int | None]) -> list:
    return [declare_file(p, fmt, rows=rows) for p, fmt, rows in files if p.is_file()]


class _WriteError(Exception):
    """Writing rows.jsonl failed (e.g. disk full): the step stops."""


# ---------------------------------------------------------------------------- memory_info

@register
class MemoryInfo:
    """``windows.info.Info`` -> one ``memory.info`` event; host from the first COMPUTERNAME."""

    name = "memory_info"

    def describe(self, item: EvidenceItem, ctx: StepContext) -> dict:
        return {"tool": "volatility3", "tool_version": _version(),
                "command": _command(item, ctx.settings, [INFO_PLUGIN, ENVARS_PLUGIN])}

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        meta = {"tool": "volatility3", "tool_version": "", "command": []}
        try:
            info = self.describe(item, ctx)
            meta = {k: info[k] for k in ("tool", "tool_version", "command")}
            return self._run(item, ctx, meta)
        except Exception as e:  # never out of a parser: a limitation
            return StepOutput("failed", None, {"host": None},
                              [f"memory_info failed: {type(e).__name__}: {e}"], **meta)

    def _run(self, item: EvidenceItem, ctx: StepContext, meta: dict) -> StepOutput:
        settings = ctx.settings
        try:
            backend = load_backend(settings.volatility_backend)
        except VolError as e:
            return StepOutput("failed", None, {"host": None}, [limitation(e, settings)], **meta)

        plugin_log, framework_log = _start_logs(ctx.work_dir)
        rows_file = ctx.work_dir / "rows.jsonl"
        notes: list[str] = []
        with plugin_log.open("w", encoding="utf-8", errors="replace", newline="\n") as plog:
            values: dict[str, object] = {}
            n_info = 0
            try:
                with _plugin_rows(backend, item, INFO_PLUGIN, settings, framework_log) as rows:
                    for _depth, row in rows:
                        n_info += 1
                        var = row.get("Variable")
                        if var is not None:
                            values[str(var)] = row.get("Value")
            except Exception as e:
                err = _as_vol_error(e)
                plog.write(f"plugin={INFO_PLUGIN} rows={n_info} status=failed reason={err}\n")
                plog.flush()
                note = limitation(err, settings) or f"{INFO_PLUGIN} failed ({err})"
                return StepOutput("failed", None, {"host": None}, [note], **meta,
                                  outputs=_declared((plugin_log, "text", None),
                                                    (framework_log, "text", None)),
                                  log_file=plugin_log)
            plog.write(f"plugin={INFO_PLUGIN} rows={n_info} status=ok reason=-\n")
            plog.flush()

            # the info row reaches the disk before envars runs: a stall there until the step
            # timeout still loads it (the runner keeps the complete lines of a killed step)
            fallback = item.host or item.label or item.evidence_id
            status, written = "done", 1
            try:
                self._write_row(rows_file, self._info_row(item, values, fallback))
            except OSError as e:
                status, written = "partial", 0
                notes.append(f"could not write rows: {e}")

            host, env_line, env_note = self._hostname(backend, item, settings, framework_log)
            plog.write(env_line + "\n")
            if host is None:
                notes.append(env_note)

        if written and host is not None and host != fallback:
            try:  # the row is replaced whole (tmp + rename): a failure keeps the fallback row
                self._write_row(rows_file, self._info_row(item, values, host), replace=True)
            except OSError as e:
                notes.append(f"memory.info row keeps host {fallback}: could not rewrite it ({e})")

        build = values.get("NtBuildLab") or values.get("NTBuildLab")
        if not build and values.get("NtMajorVersion") is not None \
                and values.get("NtMinorVersion") is not None:
            build = f"{values['NtMajorVersion']}.{values['NtMinorVersion']}"
        artifacts = {"host": host, "os": "windows", "build": None if build is None else str(build)}
        return StepOutput(status, rows_file if written else None, artifacts, notes, **meta,
                          outputs=_declared((rows_file, "jsonl", written),
                                            (plugin_log, "text", None),
                                            (framework_log, "text", None)),
                          log_file=plugin_log)

    @staticmethod
    def _info_row(item: EvidenceItem, values: dict, host: str) -> dict:
        return vol_row(INFO_PLUGIN, values, item.evidence_id, host, 0, source_file=item.path.name)

    @staticmethod
    def _write_row(rows_file: Path, row: dict, replace: bool = False) -> None:
        """Write rows.jsonl holding ``row`` (flushed when this returns). ``replace``: write a
        temporary file and rename it over rows.jsonl, so the old row stays if anything fails."""
        line = json.dumps(row, ensure_ascii=True) + "\n"
        target = rows_file.with_name(rows_file.name + ".tmp") if replace else rows_file
        try:
            with target.open("w", encoding="utf-8", newline="\n") as out:
                out.write(line)
            if replace:
                os.replace(target, rows_file)
        finally:
            if replace and target.exists():
                with contextlib.suppress(OSError):
                    target.unlink()

    @staticmethod
    def _hostname(backend, item, settings, framework_log) -> tuple[str | None, str, str]:
        """Stream envars until the first non-empty COMPUTERNAME (or ENVARS_MAX_S has passed).

        Returns (host or None, plugin-log line, note when no host). The deadline is checked
        between rows: a plugin that produces no row for a long time is bounded by the step
        timeout only."""
        start = time.monotonic()
        n = 0
        state, reason = "ok", "-"
        host = None
        try:
            with _plugin_rows(backend, item, ENVARS_PLUGIN, settings, framework_log) as rows:
                for _depth, row in rows:
                    n += 1
                    if str(row.get("Variable") or "").upper() == "COMPUTERNAME":
                        value = str(row.get("Value") or "").strip()
                        if value:
                            host = value
                            state, reason = "stopped", "COMPUTERNAME found"
                            break
                    if time.monotonic() - start >= ENVARS_MAX_S:
                        state, reason = "stopped", f"gave up after {ENVARS_MAX_S:g} s"
                        break
        except Exception as e:
            err = _as_vol_error(e)
            line = f"plugin={ENVARS_PLUGIN} rows={n} status=failed reason={err}"
            return None, line, f"hostname not found in memory ({ENVARS_PLUGIN} failed: {err})"
        line = f"plugin={ENVARS_PLUGIN} rows={n} status={state} reason={reason}"
        if host is not None:
            return host, line, ""
        if state == "stopped":
            return None, line, (f"hostname not found in memory (gave up reading environment "
                                f"variables after {ENVARS_MAX_S:g} s)")
        return None, line, "hostname not found in memory"


# ---------------------------------------------------------------------------- volatility

# Plugins whose output repeats the same record (benchmark 2, B4). Volatility 3's svcscan walks the
# service list again from every service header its scan finds and stops at a record it has "seen";
# that check compares row tuples, and a row holding an absent value (renderers.NotApplicableValue
# for a stopped service's PID, UnreadableValue for registry fields) never equals an earlier one, so
# each service comes back once per header found (43,221 rows for 727 records on a Windows 10 image).
_DEDUPE_PLUGINS = frozenset({"svcscan"})
_DEDUPE_IGNORE = frozenset({"Offset"})  # the same service in a second structure is a duplicate too


def _dedupe_key(values: dict) -> tuple:
    """Identity of a record for ``_DEDUPE_PLUGINS``: every value but its offset (name, PID, state,
    start type, binary paths, ...). Deterministic: absent values compare as None."""
    return tuple(sorted((str(k), json.dumps(_json_safe(v), sort_keys=True))
                        for k, v in values.items() if k not in _DEDUPE_IGNORE))


def _count_duplicate(row: dict, values: dict) -> None:
    """Count a dropped repeat on the kept row: ``extra.duplicates`` and, when the repeat sits at
    another offset, ``extra.duplicate_offsets`` (hex, sorted)."""
    extra = (row["event"] if row.get("kind") == "detection" else row)["extra"]
    extra["duplicates"] = int(extra.get("duplicates") or 0) + 1
    off, kept = values.get("Offset"), extra.get("Offset")
    if isinstance(off, int) and not isinstance(off, bool) and off != kept:
        offs = set(extra.get("duplicate_offsets") or [])
        offs.add(hex(off))
        extra["duplicate_offsets"] = sorted(offs, key=lambda h: int(h, 16))


def _plugins(ctx: StepContext) -> list[str]:
    """The step's plugin group (playbook params); without one, every configured plugin in order."""
    plugins = (ctx.params or {}).get("plugins")
    if plugins:
        return list(plugins)
    return list(dict.fromkeys(
        p for group in ctx.settings.memory_plugin_groups.values() for p in group))


def _remember(names: dict[int, tuple[str, datetime | None]], values: dict) -> None:
    """PID -> (name, CreateTime) of the first process seen with that PID (a later row with a
    known CreateTime replaces an entry without one)."""
    pid = _int_or_none(values.get("PID"))
    name = values.get("ImageFileName") or values.get("Process")
    if pid is None or not isinstance(name, str) or not name:
        return
    ct = _utc(values.get("CreateTime"))
    old = names.get(pid)
    if old is None or (old[1] is None and ct is not None):
        names[pid] = (name, ct)


@register
class Volatility:
    """The Volatility plugins of one group (``ctx.params["plugins"]``) -> event rows.

    rows.jsonl is line-buffered: every row reaches the file when it is written (Volatility
    produces rows far more slowly than a write costs), so a step killed on timeout keeps them,
    also while a plugin computes for minutes without producing a row."""

    name = "volatility"

    def describe(self, item: EvidenceItem, ctx: StepContext) -> dict:
        """Tool, version and command of this step, known before it runs (the runner records them
        for a step it has to kill on timeout)."""
        return {"tool": "volatility3", "tool_version": _version(),
                "command": _command(item, ctx.settings, _plugins(ctx))}

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        meta = {"tool": "volatility3", "tool_version": "", "command": []}
        host = None
        try:
            info = self.describe(item, ctx)
            meta = {k: info[k] for k in ("tool", "tool_version", "command")}
            host = ((ctx.dep_artifacts.get("memory_info") or {}).get("host")
                    or item.host or item.label or item.evidence_id)
            return self._run(item, ctx, meta, host)
        except Exception as e:  # never out of a parser: a limitation
            return StepOutput("failed", None, {"host": host},
                              [f"volatility step failed: {type(e).__name__}: {e}"], **meta)

    def _run(self, item: EvidenceItem, ctx: StepContext, meta: dict, host: str) -> StepOutput:
        settings = ctx.settings
        plugins = _plugins(ctx)
        try:
            backend = load_backend(settings.volatility_backend)
        except VolError as e:
            return StepOutput("failed", None, {"host": host}, [limitation(e, settings)], **meta)

        plugin_log, framework_log = _start_logs(ctx.work_dir)
        rows_file = ctx.work_dir / "rows.jsonl"
        notes: list[str] = []
        names: dict[int, tuple[str, datetime | None]] = {}
        total = 0
        problems = False
        write_error: BaseException | None = None
        with rows_file.open("w", encoding="utf-8", newline="\n", buffering=1) as out, \
                plugin_log.open("w", encoding="utf-8", errors="replace", newline="\n") as plog:
            for plugin in plugins:
                n, bad, first_bad, err, write_error, dups = self._plugin(
                    backend, item, plugin, host, out, names, settings, framework_log)
                total += n
                state, reason = "ok", "-"
                if dups:  # not a problem: the same record reported again (count kept in extra)
                    notes.append(f"{plugin}: {dups} duplicate record(s) dropped (the same record "
                                 f"reported again by the plugin; each kept row counts its repeats "
                                 f"in extra.duplicates)")
                if bad:
                    problems = True
                    skip = (f"{plugin}: {bad} row(s) skipped "
                            f"({type(first_bad).__name__}: {first_bad})")
                    notes.append(skip)
                    state, reason = "rows_skipped", skip.split(": ", 1)[1]
                if err is not None:
                    problems = True
                    note = _error_note(plugin, err, n, settings)
                    if note not in notes:  # a limitation is said once, not per plugin
                        notes.append(note)
                    state, reason = "failed", str(err)
                if write_error is not None:
                    state, reason = "failed", f"could not write rows: {write_error}"
                plog.write(f"plugin={plugin} rows={n} status={state} reason={reason}\n")
                plog.flush()
                if write_error is not None:
                    break

        if write_error is not None:
            notes.insert(0, f"could not write rows: {write_error}")
            status = "partial" if total else "failed"
        elif total:
            status = "partial" if problems else "done"
        elif problems:
            status = "failed"
        else:
            status = "done"
            notes.append(f"no data: {', '.join(plugins)} returned no rows")
        return StepOutput(status, rows_file, {"host": host}, notes, **meta,
                          outputs=_declared((rows_file, "jsonl", total),
                                            (plugin_log, "text", None),
                                            (framework_log, "text", None)),
                          log_file=plugin_log)

    @staticmethod
    def _plugin(backend, item, plugin, host, out, names, settings, framework_log):
        """Stream one plugin into ``out``.

        Returns (rows written, rows skipped, first skip error, VolError or None, write error or
        None, duplicates dropped). A row that cannot be converted is counted and skipped; a
        VolError (or any other error from the backend) ends the plugin, keeping the rows before
        it. Plugins in ``_DEDUPE_PLUGINS`` are held until the plugin ends (see ``_dedupe_key``)."""
        n = bad = dups = 0
        first_bad: BaseException | None = None
        err: VolError | None = None
        held: dict[tuple, dict] | None = {} if short_name(plugin) in _DEDUPE_PLUGINS else None

        def write(line: str) -> None:
            try:
                out.write(line)
            except Exception as e:
                raise _WriteError(e) from e

        try:
            try:
                with _plugin_rows(backend, item, plugin, settings, framework_log) as rows:
                    for depth, values in rows:
                        key = None
                        try:
                            if held is not None:
                                key = _dedupe_key(values)
                                if key in held:
                                    _count_duplicate(held[key], values)
                                    dups += 1
                                    continue
                            row = vol_row(plugin, values, item.evidence_id, host, n + bad, depth,
                                          names, item.path.name)
                            line = json.dumps(row, ensure_ascii=True) + "\n"
                        except Exception as e:  # one bad row must not cost the plugin's other rows
                            bad += 1
                            first_bad = first_bad or e
                            continue
                        if key is not None:
                            held[key] = row
                        else:
                            write(line)
                        n += 1
                        _remember(names, values)
            except _WriteError:
                raise
            except Exception as e:
                err = _as_vol_error(e)
            if held:  # first-seen order; the rows before an error are kept as for the others
                n = 0
                for row in held.values():
                    write(json.dumps(row, ensure_ascii=True) + "\n")
                    n += 1
        except _WriteError as e:
            return n, bad, first_bad, None, e.__cause__ or e, dups
        return n, bad, first_bad, err, None, dups
