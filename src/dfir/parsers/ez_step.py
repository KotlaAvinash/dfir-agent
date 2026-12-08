"""Eric Zimmerman tool steps: one pipeline step per EZ command-line tool, run on the files
extract_triage copied into ``02_extracted/<label>/<drive>/``.

Each step (an ``EzStep`` subclass, registered under its catalog step id) owns the artifact_engine
keys of its tool (``dfir.eztools.catalog``). For keys set to ``ez`` or ``both`` it runs the tool when
the tool is installed, verified and runnable and there is input; its raw CSVs are kept under
``03_parsed/<label>/ez/<tool>/`` and mapped into event rows. When the tool is unavailable (not
installed, signature or hash wrong, .NET runtime missing) or there is no input, the step falls back
to the Dissect plugins listed for those keys, in-process. Keys set to ``dissect`` are left to the
``dissect_<group>`` steps (which in turn skip the plugins of ``ez`` keys)."""
from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from dfir.activity import declare_file
from dfir.eztools.catalog import ENGINE_KEYS, TOOLS, engine_for, engine_key_for_plugin
from dfir.intake.manifest import EvidenceItem
from dfir.parsers import dissect_windows as dw
from dfir.pipeline.base import StepContext, StepOutput, register
from dfir.toolreg.argv import fill_args
from dfir.toolreg.csvrows import CsvReader, make_row, parse_ts
from dfir.toolreg.proc import run_tool
from dfir.toolreg.registry import ToolEntry, load_registry
from dfir.toolreg.status import ToolStatus, tool_status

_FLUSH_S = 1.0  # rows reach rows.jsonl at least this often (kept if the step is killed)
_MIN_TIMEOUT_S = 60  # the tools' share of the step timeout is never less than this ...
_MARGIN_S = 60  # ... and leaves this much of it for mapping the CSVs and writing the outputs
_TAIL_LINES = 8
_TRUNCATE = 4000
_TRUNCATED = "…[truncated]"
# ANSI/VT escape sequences (CSI, OSC ... BEL/ST, single-char escapes) and other C0 controls
# (the same expression as dfir.parsers.hayabusa)
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]"
                   r"|[\x00-\x08\x0b-\x1f\x7f]")
_BRACES = re.compile(r"\{([^{}]*)\}")
# what an artifact key is called in a "not parsed" note
_HUMAN = {"jumplist": "jump lists"}


@dataclass
class Invocation:
    argv: list[str]
    csv_dir: Path
    label: str
    inputs: list[Path] = field(default_factory=list)  # the input files this invocation covers


def _expand_braces(pattern: str) -> list[str]:
    """``a/{X,Y}/b`` -> ``["a/X/b", "a/Y/b"]`` (pathlib's glob has no brace sets)."""
    m = _BRACES.search(pattern)
    if m is None:
        return [pattern]
    out: list[str] = []
    for alt in m.group(1).split(","):
        out.extend(_expand_braces(pattern[:m.start()] + alt + pattern[m.end():]))
    return out


def _tail(log: Path, offset: int, n: int = _TAIL_LINES) -> str:
    """The last ``n`` non-blank lines the log got after ``offset``, ANSI stripped, ' / ' joined."""
    try:
        with open(log, "rb") as fh:
            fh.seek(offset)
            text = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    lines = [_ANSI.sub("", x).strip() for x in text.splitlines()]
    return " / ".join([x for x in lines if x][-n:])


def _truncate(value: str | None) -> str | None:
    if value is not None and len(value) > _TRUNCATE:
        return value[:_TRUNCATE] + _TRUNCATED
    return value


def _rel(path: Path, base: Path | None) -> str:
    try:
        return Path(path).resolve().relative_to(Path(base).resolve()).as_posix() if base else Path(path).as_posix()
    except (ValueError, OSError):
        return Path(path).as_posix()


def _clear_csvs(folder: Path) -> None:
    """Remove the CSVs (and EZ console logs, ``<stamp>_<Tool>_<version>_ConsoleLog.txt``) an earlier
    run of the step left in its raw folder (never raises)."""
    if not folder.is_dir():
        return
    for p in [*folder.rglob("*.csv"), *folder.rglob("*_ConsoleLog.txt")]:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            p.unlink()
        except OSError:
            pass


class EzStep:
    """Base of the EZ tool steps. Subclasses set ``name`` (the catalog step id) and ``tool`` (the
    registry name), override ``map_csv`` and, when the registry argv is not enough, ``extra_args``
    (append flags or replace a flag's value; the base argv always comes from the registry entry's
    ``run.args`` through ``fill_args``) or ``inputs`` / ``invocations``."""

    name = ""
    tool: str = ""

    # --- what the tool owns --------------------------------------------------------------------

    def _keys(self) -> tuple[str, ...]:
        t = TOOLS.get(self.tool)
        return tuple(t.engine_keys) if t else ()

    def _engines(self, settings) -> str:
        return ",".join(f"{k}={engine_for(k, settings)}" for k in self._keys())

    def _entry(self, settings) -> ToolEntry:
        entry = load_registry(settings).get(self.tool)
        if entry is None or entry.run is None:
            raise ValueError(f"{self.tool} has no run spec in the tool registry")
        return entry

    @property
    def csv_name(self) -> str:
        """The ``{name}`` placeholder: the CSV base name the tool is asked to write."""
        return self.tool.lower()

    # --- hooks ---------------------------------------------------------------------------------

    def inputs(self, ctx: StepContext, roots: list[Path]) -> list[Path]:
        """Files matching the registry entry's ``run.inputs`` globs under each drive root."""
        patterns = [p for g in self._entry(ctx.settings).run.inputs for p in _expand_braces(g)]
        found: dict[str, Path] = {}
        for root in roots:
            for pat in patterns:
                try:
                    hits = list(root.glob(pat))
                except (OSError, ValueError):
                    continue
                for h in hits:
                    if h.is_file():
                        found.setdefault(os.path.normcase(str(h)), h)
        return sorted(found.values(), key=lambda p: str(p).lower())

    def extra_args(self, argv: list[str], *, ctx: StepContext, exe: Path) -> list[str]:
        """The final argv of one invocation (default: unchanged). Use ``toolreg.argv.set_flag`` to
        replace a flag's value or append a flag."""
        return argv

    def invocations(self, exe: Path, inputs: list[Path], out_dir: Path, ctx: StepContext) -> list[Invocation]:
        """``run.input_flag_mode`` dir: one invocation per folder holding inputs; file / each_file:
        one per input file. CSVs go to ``out_dir/<drive>`` (``.../<drive>/<n>`` when a drive has
        several invocations)."""
        entry = self._entry(ctx.settings)
        mode = entry.run.input_flag_mode
        base = ctx.extract_dir
        units: list[Path] = []
        if mode == "dir":
            for p in inputs:
                if p.parent not in units:
                    units.append(p.parent)
        else:
            units = list(inputs)

        def drive(p: Path) -> str:
            try:
                return p.relative_to(base).parts[0] if base else "_"
            except (ValueError, IndexError):
                return "_"

        per_drive: dict[str, int] = {}
        for u in units:
            per_drive[drive(u)] = per_drive.get(drive(u), 0) + 1
        seen: dict[str, int] = {}
        out: list[Invocation] = []
        for u in units:
            d = drive(u)
            seen[d] = seen.get(d, 0) + 1
            csv_dir = out_dir / d if per_drive[d] == 1 else out_dir / d / str(seen[d])
            kw = {"input_dir": u} if mode == "dir" else {"input": u}
            argv = fill_args(entry.run.args, exe=exe, out_dir=csv_dir, name=self.csv_name, **kw)
            argv = self.extra_args(argv, ctx=ctx, exe=exe)
            covered = [p for p in inputs if p.parent == u] if mode == "dir" else [u]
            out.append(Invocation(argv, csv_dir, _rel(u, base), covered))
        return out

    def after_invocation(self, inv: Invocation, records: dict[str, int]) -> list[str]:
        """Notes on an invocation that exited 0 (``records``: CSV file name -> records read), e.g.
        inputs the tool skipped without failing. Default: none."""
        return []

    def read_csv(self, path: Path) -> CsvReader:
        """A CsvReader whose counts the step reports (records, malformed records)."""
        reader = CsvReader(path)
        self.__dict__.setdefault("_readers", {})[str(path)] = reader
        return reader

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        """Rows of one CSV the tool wrote (default: every column in ``extra``, no timestamp)."""
        for line, rec in self.read_csv(csv_path):
            yield make_row(evidence_id=evidence_id, host=host, tool=self.tool, artifact=self.tool.lower(),
                           csv_rel=csv_rel, line=line, rec=rec, ts=None)

    def extra_key(self, settings) -> str:
        """Anything else the step's result depends on (RECmd: the batch file)."""
        return ""

    # --- runner hooks --------------------------------------------------------------------------

    def resume_key(self, item, settings) -> str:
        st = tool_status(self.tool, settings)
        if not st.available:
            return f"ez:{self.tool}:unavailable:{st.reason}:{self._engines(settings)}"
        return (f"ez:{self.tool}:{st.version}:{st.exe_sha256[:16]}:{st.data_fingerprint[:16]}:"
                f"{self._engines(settings)}:{self.extra_key(settings)}")

    def describe(self, item, ctx) -> dict:
        """Tool, version and command, known before the step runs (kept if it is killed)."""
        try:
            wanted = self._wanted(ctx.settings)
            st = tool_status(self.tool, ctx.settings)
            if wanted and st.available and st.exe is not None:
                inputs = self.inputs(ctx, self._roots(ctx))
                if inputs:
                    raw = self._raw_dir(ctx)
                    invs = self.invocations(st.exe, inputs, raw, ctx)
                    if invs:
                        return {"tool": self.tool, "tool_version": st.version, "command": list(invs[0].argv)}
            if wanted:
                plugins = [p for k in wanted for p in ENGINE_KEYS[k][2]]
                if plugins:
                    return {"tool": "dissect.target", "tool_version": dw._version(),
                            "command": self._dissect_command(item, plugins)}
            return {"tool": self.tool, "tool_version": st.version, "command": []}
        except Exception:  # noqa: BLE001 - describe never fails a step
            return {"tool": self.tool, "tool_version": "", "command": []}

    # --- run -----------------------------------------------------------------------------------

    def _wanted(self, settings) -> list[str]:
        return [k for k in self._keys() if engine_for(k, settings) in ("ez", "both")]

    @staticmethod
    def _roots(ctx: StepContext) -> list[Path]:
        ex = ctx.extract_dir
        if ex is None or not Path(ex).is_dir():
            return []
        return sorted((p for p in Path(ex).iterdir()
                       if p.is_dir() and len(p.name) == 1 and p.name.isalpha()), key=lambda p: p.name)

    def _raw_dir(self, ctx: StepContext) -> Path:
        return (ctx.parsed_dir or ctx.work_dir / "raw") / "ez" / self.tool

    @staticmethod
    def _dissect_command(item, plugins: list[str]) -> list[str]:
        return ["dissect.target", "Target.open", str(item.path), "plugins=" + ",".join(plugins)]

    def _dissect_note(self, settings) -> str:
        keys = list(self._keys())
        groups = [g for g, plugins in (getattr(settings, "dissect_plugin_groups", None) or {}).items()
                  if any(engine_key_for_plugin(str(p)) in keys for p in plugins)]
        head = f"artifact_engine is dissect for {', '.join(keys)}"
        if not groups:
            return f"{head}: no dissect_plugin_groups group has a plugin for it, so it is not parsed"
        steps = ", ".join(f"dissect_{g}" for g in groups)
        return f"{head}: parsed by the {steps} step{'s' if len(groups) > 1 else ''}"

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        settings = ctx.settings
        wanted = self._wanted(settings)
        if not wanted:
            return StepOutput("done", None, notes=[self._dissect_note(settings)], tool=self.tool)
        host = item.host or ""
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        st = tool_status(self.tool, settings)
        roots = self._roots(ctx)
        inputs = self.inputs(ctx, roots) if roots else []
        raw_dir = self._raw_dir(ctx)
        _clear_csvs(raw_dir)  # the raw folder holds this step's latest output only
        if st.available and st.exe is not None and inputs:
            invs = self.invocations(st.exe, inputs, raw_dir, ctx)
            if invs:
                return self._run_tool(item, ctx, st, invs, host, raw_dir)
        unavailable = not st.available or st.exe is None
        why = (f"{self.tool} unavailable ({st.reason}: {st.detail})" if unavailable
               else f"no {self.tool} input in 02_extracted")
        return self._fallback(item, ctx, wanted, host, why, unavailable, raw_dir, st)

    def _map_into(self, path: Path, rel: str, item, host: str, out, notes: list[str],
                  clock: list[float]) -> tuple[int, int]:
        """Write the rows of one CSV; (rows written, records read)."""
        readers = self.__dict__.setdefault("_readers", {})
        readers.pop(str(path), None)
        n = 0
        try:
            for row in self.map_csv(path, rel, item.evidence_id, host):
                out.write(json.dumps(row, ensure_ascii=True) + "\n")
                n += 1
                if time.monotonic() - clock[0] >= _FLUSH_S:
                    out.flush()
                    clock[0] = time.monotonic()
        except Exception as e:  # noqa: BLE001 - one bad CSV must not cost the others
            notes.append(f"{rel}: mapping stopped after {n} row(s): {type(e).__name__}: {e}")
        out.flush()
        reader = readers.pop(str(path), None)
        if reader is not None and reader.bad:
            notes.append(f"{rel}: {reader.bad} malformed record(s) skipped")
        return n, reader.rows if reader is not None else n

    def _run_tool(self, item, ctx: StepContext, st: ToolStatus, invs: list[Invocation], host: str,
                  raw_dir: Path) -> StepOutput:
        exe = Path(st.exe)
        log = ctx.work_dir / f"{self.tool.lower()}.log"
        log.write_bytes(b"")
        total = ctx.timeout_s or ctx.settings.step_timeout_s or 7200
        per = max(_MIN_TIMEOUT_S, total - _MARGIN_S) / len(invs)
        rows_file = ctx.work_dir / "rows.jsonl"
        notes: list[str] = []
        outputs = []
        mapped: set[str] = set()
        n_rows = 0
        failed = 0
        clock = [time.monotonic()]
        with rows_file.open("w", encoding="utf-8", newline="\n") as out:
            for inv in invs:
                inv.csv_dir.mkdir(parents=True, exist_ok=True)
                with open(log, "ab") as lf:
                    lf.write(f"== {inv.label}: {json.dumps(inv.argv)}\n".encode("utf-8"))
                offset = log.stat().st_size
                res = run_tool(inv.argv, cwd=exe.parent, log_path=log, timeout_s=per)
                csvs = sorted((p for p in inv.csv_dir.rglob("*.csv") if str(p) not in mapped),
                              key=lambda p: str(p).lower())
                counts: dict[str, int] = {}
                for c in csvs:
                    mapped.add(str(c))
                    rel = _rel(c, ctx.case_dir)
                    n, records = self._map_into(c, rel, item, host, out, notes, clock)
                    n_rows += n
                    counts[c.name] = counts.get(c.name, 0) + records
                    outputs.append(declare_file(c, "csv", rows=records))
                if res.returncode == 0 and not res.timed_out and res.error is None and csvs:
                    try:
                        notes.extend(self.after_invocation(inv, counts))
                    except Exception:  # noqa: BLE001 - a note must never fail the step
                        pass
                if res.timed_out:
                    failed += 1
                    notes.append(f"{self.tool} timed out after {per:g}s on {inv.label}; "
                                 f"log tail: {_tail(log, offset)}")
                elif res.error is not None:
                    failed += 1
                    notes.append(f"{self.tool} could not start on {inv.label}: {res.error}")
                elif res.returncode != 0:
                    failed += 1
                    notes.append(f"{self.tool} exited {res.returncode} on {inv.label}; "
                                 f"log tail: {_tail(log, offset)}")
        # an invocation that exited 0 without a CSV found nothing to parse (not a failure)
        if failed:
            status = "partial" if n_rows else "failed"
        else:
            status = "done"
            if not n_rows:
                notes.append(f"no data: {self.tool} found no records")
        if len(invs) > 1:
            notes.append(f"{len(invs)} {self.tool} invocations; the command shown is the first")
        return StepOutput(status, rows_file, {"host": host, "raw_dir": str(raw_dir), "engine": "ez"}, notes,
                          tool=self.tool, tool_version=st.version, command=list(invs[0].argv),
                          outputs=[declare_file(rows_file, "jsonl", rows=n_rows), *outputs,
                                   declare_file(log, "text")],
                          log_file=log)

    def _fallback(self, item, ctx: StepContext, wanted: list[str], host: str, why: str,
                  unavailable: bool, raw_dir: Path, st: ToolStatus) -> StepOutput:
        plugins = [p for k in wanted for p in ENGINE_KEYS[k][2]]
        notes: list[str] = []
        if plugins:
            notes.append(f"{why}; parsed with Dissect plugins {', '.join(plugins)} instead")
        elif unavailable:
            notes.append(why)
        for k in wanted:
            if ENGINE_KEYS[k][2]:
                continue
            lead = f"{self.tool} unavailable" if unavailable else why
            notes.append(f"{lead} and Dissect has no {k} plugin: {_HUMAN.get(k, k)} not parsed")
        rows_file = ctx.work_dir / "rows.jsonl"
        artifacts = {"host": host, "raw_dir": str(raw_dir), "engine": "dissect-fallback"}
        if not plugins:
            rows_file.write_text("", encoding="utf-8")
            return StepOutput("done", rows_file, artifacts, notes, tool=self.tool, tool_version=st.version,
                              outputs=[declare_file(rows_file, "jsonl", rows=0)])
        command = self._dissect_command(item, plugins)
        version = dw._version()
        holder: list = []
        try:
            target, dhost, failure = dw._open_windows(item, holder, command)
            if failure is not None:
                failure.notes = [*notes, *failure.notes]
                failure.artifacts = artifacts
                return failure
            host = host or dhost or ""
            artifacts["host"] = host
            plugin_log = ctx.work_dir / "dissect.log"
            total = 0
            states: list[str] = []
            pnotes: list[str] = []
            with rows_file.open("w", encoding="utf-8", newline="\n") as out, \
                    plugin_log.open("w", encoding="utf-8", errors="replace", newline="\n") as plog, \
                    dw._UnsplitCommands() as unsplit:
                for p in plugins:
                    before = unsplit.count
                    n, state, reason = dw._run_plugin(target, p, item.evidence_id, host, out, pnotes)
                    if unsplit.count > before:
                        pnotes.append(f"{p}: {unsplit.count - before} command value(s) not split "
                                      f"(unbalanced quotes)")
                    states.append(state)
                    total += n
                    plog.write(f"plugin={p} records={n} status={state} reason={reason}\n")
                    plog.flush()
            if total == 0 and all(s == "unsupported" for s in states):
                status = "done"
                pnotes = [f"no data: {', '.join(plugins)} not present on this image"]
            elif total == 0:
                status = "failed"
            else:
                status = "done" if all(s == "ok" for s in states) else "partial"
            return StepOutput(status, rows_file, artifacts, [*notes, *pnotes], tool="dissect.target",
                              tool_version=version, command=command,
                              outputs=[declare_file(rows_file, "jsonl", rows=total),
                                       declare_file(plugin_log, "text")],
                              log_file=plugin_log)
        finally:
            dw._close_all(holder)


@register
class EzPECmd(EzStep):
    """PECmd on each drive's Prefetch folder: ``pecmd.csv`` (one record per .pf, artifact
    ``prefetch``) and ``pecmd_Timeline.csv`` (one record per recorded run, ``prefetch.run``)."""

    name = "ez_pecmd"
    tool = "PECmd"

    def after_invocation(self, inv: Invocation, records: dict[str, int]) -> list[str]:
        """PECmd exits 0 when it cannot parse a .pf (bad signature, truncated): say how many."""
        parsed = sum(n for name, n in records.items() if not name.lower().endswith("_timeline.csv"))
        if inv.inputs and parsed < len(inv.inputs):
            return [f"{self.tool} parsed {parsed} of {len(inv.inputs)} .pf file(s) in {inv.label}; "
                    f"see {self.tool.lower()}.log for the failed ones"]
        return []

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        timeline = csv_path.name.lower().endswith("_timeline.csv")
        for line, rec in self.read_csv(csv_path):
            exe = rec.get("ExecutableName") or ""
            if timeline:
                yield make_row(evidence_id=evidence_id, host=host, tool=self.tool, artifact="prefetch.run",
                               csv_rel=csv_rel, line=line, rec=rec, ts=parse_ts(rec.get("RunTime")),
                               process=exe, event_type="execution", message=f"prefetch.run: {exe} ran")
                continue
            rec = dict(rec)
            for col in ("FilesLoaded", "Directories"):
                if col in rec:
                    rec[col] = _truncate(rec[col])
            yield make_row(evidence_id=evidence_id, host=host, tool=self.tool, artifact="prefetch",
                           csv_rel=csv_rel, line=line, rec=rec, ts=parse_ts(rec.get("LastRun")),
                           process=exe, object_path=rec.get("SourceFilename"), event_type="prefetch",
                           message=(f"prefetch: {exe} run_count={rec.get('RunCount') or ''} "
                                    f"last_run={rec.get('LastRun') or ''}"))
