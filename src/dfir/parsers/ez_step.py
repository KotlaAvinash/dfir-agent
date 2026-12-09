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
from dfir.toolreg.globs import expand_braces
from dfir.toolreg.proc import run_tool
from dfir.toolreg.registry import ToolEntry, load_registry
from dfir.toolreg.status import ToolStatus, tool_status

_FLUSH_S = 1.0  # rows reach rows.jsonl at least this often (kept if the step is killed)
_MIN_TIMEOUT_S = 60  # the tools' share of the step timeout is never less than this ...
_MARGIN_S = 60  # ... and leaves this much of it for mapping the CSVs and writing the outputs
_MIN_INVOCATION_S = 30  # one invocation gets what is left of that share, but at least this
_TAIL_LINES = 8
_TRUNCATE = 4000
_TRUNCATED = "…[truncated]"
# ANSI/VT escape sequences (CSI, OSC ... BEL/ST, single-char escapes) and other C0 controls
# (the same expression as dfir.parsers.hayabusa)
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]"
                   r"|[\x00-\x08\x0b-\x1f\x7f]")
# what the EZ tools print when they catch an exception and still exit 0: "There was an error"
# (AppCompatCacheParser on a file that is not a hive), "Error processing <file>. Message: ..."
# (JLECmd on a damaged jump list), "Error processing file! Message: ..." (SrumECmd)
_EZ_ERROR = re.compile(r"\bThere was an error\b|\bError processing\b")
# what an artifact key is called in a "not parsed" note
_HUMAN = {"jumplist": "jump lists"}


@dataclass
class Invocation:
    argv: list[str]
    csv_dir: Path
    label: str
    inputs: list[Path] = field(default_factory=list)  # the input files this invocation covers
    stdout: Path | None = None  # the tool's stdout goes to this file (registry ``run.stdout``)
    timeout_s: float | None = None  # caps this invocation's share of the step budget (``run.timeout_s``)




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


def _rows_written(out: StepOutput) -> int:
    return next((o.rows for o in out.outputs if Path(o.path).name == "rows.jsonl"), 0) or 0


def degraded(fb: StepOutput) -> StepOutput:
    """A Dissect fallback run because the EZ tool could not do its part: ``partial`` when the
    fallback wrote rows, ``failed`` when it found nothing either (a failure to open the image keeps
    its own status)."""
    if fb.status != "failed":
        fb.status = "partial" if _rows_written(fb) else "failed"
    return fb


class EzStep:
    """Base of the EZ tool steps. Subclasses set ``name`` (the catalog step id) and ``tool`` (the
    registry name), override ``map_csv`` and, when the registry argv is not enough, ``extra_args``
    (append flags or replace a flag's value; the base argv always comes from the registry entry's
    ``run.args`` through ``fill_args``) or ``inputs`` / ``invocations``."""

    name = ""
    tool: str = ""
    # the runner runs the step again whenever a step it comes after (extract_triage) runs again:
    # its input is the files that step wrote
    follows_inputs = True
    # one run over the whole extraction instead of one per input folder / file (see invocations)
    whole_extract = False
    engine = "ez"  # the step result's artifacts["engine"] when the tool ran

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
        """Files matching the registry entry's ``run.inputs`` globs under each drive root. A hit whose
        resolved path is not under its root (a ``..`` pattern, a link or junction out of it) is
        dropped and counted (``outside_note``)."""
        patterns = [p for g in self._entry(ctx.settings).run.inputs for p in expand_braces(g)]
        found: dict[str, Path] = {}
        outside: set[str] = set()
        for root in roots:
            try:
                base = root.resolve()
            except OSError:
                continue
            for pat in patterns:
                try:
                    hits = list(root.glob(pat))
                except (OSError, ValueError):
                    continue
                for h in hits:
                    try:
                        inside = h.resolve().is_relative_to(base)
                    except (OSError, RuntimeError):
                        inside = False
                    if not inside:
                        outside.add(os.path.normcase(str(h)))
                    elif h.is_file():
                        found.setdefault(os.path.normcase(str(h)), h)
        self.__dict__["_outside"] = len(outside)
        return sorted(found.values(), key=lambda p: str(p).lower())

    def outside_note(self) -> str | None:
        """The note of the last ``inputs`` call when it dropped paths outside their drive root."""
        n = self.__dict__.get("_outside", 0)
        if not n:
            return None
        return (f"{n} input path(s) outside 02_extracted/<label>/<drive> matched {self.tool}'s run.inputs and "
                f"were dropped (a .. pattern, or a link or junction out of the drive folder)")

    def extra_args(self, argv: list[str], *, ctx: StepContext, exe: Path) -> list[str]:
        """The final argv of one invocation (default: unchanged). Use ``toolreg.argv.set_flag`` to
        replace a flag's value or append a flag."""
        return argv

    def invocations(self, exe: Path, inputs: list[Path], out_dir: Path, ctx: StepContext) -> list[Invocation]:
        """``whole_extract``: one invocation with ``{input_dir}`` = the whole ``02_extracted/<label>``
        folder (a tool that recurses and finds its files itself), CSVs in ``out_dir``. Otherwise
        ``run.input_flag_mode`` dir: one invocation per folder holding inputs; file / each_file:
        one per input file. CSVs go to ``out_dir/<drive>`` (``.../<drive>/<n>`` when a drive has
        several invocations)."""
        entry = self._entry(ctx.settings)
        if self.whole_extract:
            if not inputs:
                return []
            argv = fill_args(entry.run.args, exe=exe, out_dir=out_dir, name=self.csv_name,
                             input_dir=Path(ctx.extract_dir))
            return [Invocation(self.extra_args(argv, ctx=ctx, exe=exe), out_dir, "02_extracted", list(inputs))]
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

    def on_no_records(self, inv: Invocation, output: str, ctx: StepContext, *, log: Path, retried: bool,
                      timeout_s: float) -> tuple[Invocation | None, list[str], bool]:
        """An invocation that did not time out or fail to start read no record (``output``: what it
        printed, ANSI stripped). Returns (an invocation to run once in its place, notes, failed):
        e.g. SrumECmd repairs a copy of a dirty database and runs on it. ``retried``: this is the
        retry's outcome (no further retry is run). ``failed`` counts the invocation as failed (the
        notes say why). Default: nothing to do."""
        return None, [], False

    def read_csv(self, path: Path) -> CsvReader:
        """A CsvReader whose counts the step reports (records, malformed records)."""
        reader = CsvReader(path)
        self.__dict__.setdefault("_readers", {})[str(path)] = reader
        return reader

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        """Rows of one CSV the tool wrote (default: every column in ``extra``, no timestamp)."""
        for line, rec in self.read_csv(csv_path):
            yield self.row(evidence_id=evidence_id, host=host, artifact=self.tool.lower(),
                           csv_rel=csv_rel, line=line, rec=rec, ts=None)

    def extra_key(self, settings) -> str:
        """Anything else the step's result depends on (RECmd: the batch file)."""
        return ""

    # --- output hooks (the generic registry-tool step overrides these) -------------------------

    def output_files(self, folder: Path) -> list[Path]:
        """The files one invocation wrote into ``folder`` (default: its CSVs, recursively)."""
        return sorted(folder.rglob("*.csv"), key=lambda p: str(p).lower())

    def maps(self, path: Path) -> bool:
        """Is ``path`` mapped into rows (``map_file``)? Otherwise it is only declared as an output."""
        return True

    def output_format(self, path: Path) -> str:
        """The declared format of an output file."""
        return "csv"

    def map_file(self, path: Path, rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        """Rows of one output file (default: ``map_csv``)."""
        return self.map_csv(path, rel, evidence_id, host)

    def no_data_note(self, outputs: list) -> str | None:
        """The note of a run that ended without failure and without rows."""
        return f"no data: {self.tool} found no records"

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
                plugins = [p for k in wanted if engine_for(k, ctx.settings) == "ez" for p in ENGINE_KEYS[k][2]]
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
        steps = self._group_steps(keys, settings)
        head = f"artifact_engine is dissect for {', '.join(keys)}"
        if not steps:
            return f"{head}: no dissect_plugin_groups group has a plugin for it, so it is not parsed"
        return f"{head}: parsed by the {', '.join(steps)} step{'s' if len(steps) > 1 else ''}"

    def _group_steps(self, keys: list[str], settings) -> list[str]:
        """The dissect_<group> steps whose plugins cover ``keys``."""
        return [f"dissect_{g}" for g, plugins in (getattr(settings, "dissect_plugin_groups", None) or {}).items()
                if any(engine_key_for_plugin(str(p)) in keys for p in plugins)]

    def row(self, **kw) -> dict:
        """``csvrows.make_row`` for this step: its tool, and the extract dir the tool read, so a path
        column given as ``object_path`` becomes the path in the image (raw value kept in ``extra``)."""
        kw.setdefault("tool", self.tool)
        kw.setdefault("extract_dir", self.__dict__.get("_extract_dir"))
        return make_row(**kw)

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        self.__dict__["_outside"] = 0
        out = self._run_ez(item, ctx)
        note = self.outside_note()
        if note:
            out.notes = [note, *out.notes]
        return out

    def _run_ez(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        settings = ctx.settings
        wanted = self._wanted(settings)
        if not wanted:
            return StepOutput("done", None, notes=[self._dissect_note(settings)], tool=self.tool)
        self.__dict__["_extract_dir"] = ctx.extract_dir
        host = item.host or ""
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        raw_dir = self._raw_dir(ctx)
        _clear_csvs(raw_dir)  # the raw folder holds this step's latest output only
        version = ""
        try:
            st = tool_status(self.tool, settings)
            version = st.version
            unavailable = not st.available or st.exe is None
            roots = self._roots(ctx)
            inputs = self.inputs(ctx, roots) if roots and not unavailable else []
            invs = self.invocations(st.exe, inputs, raw_dir, ctx) if inputs else []
        except Exception as e:  # noqa: BLE001 - a broken registry entry or status is a limitation
            why = f"{self.tool} unavailable (error: {type(e).__name__}: {e})"
            return self._fallback(item, ctx, wanted, host, why, True, raw_dir, version)
        if invs:
            out = self._run_tool(item, ctx, st, invs, host, raw_dir)
            if out.status == "failed":
                return self._after_tool_failure(item, ctx, wanted, host, raw_dir, out)
            return out
        why = (f"{self.tool} unavailable ({st.reason}: {st.detail})" if unavailable
               else f"no {self.tool} input in 02_extracted")
        return self._fallback(item, ctx, wanted, host, why, unavailable, raw_dir, version)

    def _after_tool_failure(self, item, ctx: StepContext, wanted: list[str], host: str, raw_dir: Path,
                            out: StepOutput) -> StepOutput:
        """The tool ran and failed with no rows: the Dissect fallback runs too (keys set to ``ez``).
        Status follows the fallback's rows (``partial``; ``failed`` when it found none either)."""
        ez_keys = [k for k in wanted if engine_for(k, ctx.settings) == "ez"]
        if not any(ENGINE_KEYS[k][2] for k in ez_keys):
            return out
        deadline = self.__dict__.get("_deadline")
        if (deadline is not None and any("timed out" in n for n in out.notes)
                and deadline - time.monotonic() < _MIN_INVOCATION_S):
            out.notes = [*out.notes, f"{self.tool} timed out and the step's tool time budget is used up: "
                                     f"the Dissect fallback was not run"]
            return out
        fb =self._fallback(item, ctx, wanted, host, f"{self.tool} failed with no rows", False, raw_dir,
                            out.tool_version)
        rows = _rows_written(fb)
        keep = [o for o in out.outputs if Path(o.path).name != "rows.jsonl"]
        fb.status = "partial" if rows else "failed"
        fb.notes = [*out.notes, *fb.notes]
        fb.outputs = [*fb.outputs, *keep]
        fb.artifacts = {**fb.artifacts, "ez_command": list(out.command)}
        fb.log_file = out.log_file
        return fb

    def uncovered_keys(self, invs: list[Invocation], ctx: StepContext) -> list[str]:
        """Wanted ``ez`` keys no invocation covers although the tool ran (default: none). MFTECmd:
        the key of a file kind the extraction lacks."""
        return []

    def _dissect_gap(self, item, ctx: StepContext, keys: list[str], host: str,
                     out) -> tuple[int, list[str], bool, list]:
        """The Dissect plugins of ``keys`` run in-process, their rows written to the open rows file
        ``out``. Returns (rows, notes, nothing_parsed, declared log outputs)."""
        plugins = [p for k in keys for p in ENGINE_KEYS[k][2]]
        no_plugin = [k for k in keys if not ENGINE_KEYS[k][2]]
        names = ", ".join(keys)
        notes = [f"{self.tool} had no input for {names}"
                 + (f"; parsed with Dissect plugins {', '.join(plugins)} instead" if plugins else "")]
        notes += [f"Dissect has no {k} plugin: {_HUMAN.get(k, k)} not parsed" for k in no_plugin]
        if not plugins:
            return 0, notes, True, []
        holder: list = []
        total = 0
        try:
            target, dhost, failure = dw._open_windows(item, holder, self._dissect_command(item, plugins))
            if failure is not None:
                return 0, [*notes, *failure.notes, f"Dissect could not open the image for {names}"], True, []
            plugin_log = ctx.work_dir / "dissect.log"
            with plugin_log.open("w", encoding="utf-8", errors="replace", newline="\n") as plog:
                total, states, pnotes = dw._run_plugins(target, plugins, item.evidence_id, host or dhost or "",
                                                        out, plog)
            _status, pnotes = dw.plugins_status(total, states, plugins, pnotes)
            out.flush()
            if not total:
                pnotes = [*pnotes, f"Dissect found no {names} records either: not parsed"]
            return total, [*notes, *pnotes], not total, [declare_file(plugin_log, "text")]
        except Exception as e:  # noqa: BLE001 - a limitation, never an abort
            return total, [*notes, f"Dissect fallback for {names} failed: {type(e).__name__}: {e}"], not total, []
        finally:
            dw._close_all(holder)

    def _map_into(self, path: Path, rel: str, item, host: str, out, notes: list[str],
                  clock: list[float]) -> tuple[int, int]:
        """Write the rows of one CSV; (rows written, records read)."""
        readers = self.__dict__.setdefault("_readers", {})
        readers.pop(str(path), None)
        n = 0
        try:
            for row in self.map_file(path, rel, item.evidence_id, host):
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
        budget = max(_MIN_TIMEOUT_S, total - _MARGIN_S)  # the tools' share of the step timeout
        deadline = time.monotonic() + budget
        self.__dict__["_deadline"] = deadline
        rows_file = ctx.work_dir / "rows.jsonl"
        notes: list[str] = []
        outputs = []
        mapped: set[str] = set()
        n_rows = 0
        failed = 0
        clock = [time.monotonic()]
        with rows_file.open("w", encoding="utf-8", newline="\n") as out:
            for i, inv in enumerate(invs):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    failed += 1
                    left = invs[i:]
                    notes.append(f"{len(left)} {self.tool} invocation(s) not run "
                                 f"({', '.join(x.label for x in left)}): the step's tool time budget of "
                                 f"{budget:.0f}s was used up")
                    break
                retried = False
                hook_failed = False
                while True:
                    # each invocation may use what is left of the budget (at least _MIN_INVOCATION_S)
                    per = min(budget, max(_MIN_INVOCATION_S, remaining))
                    if inv.timeout_s:
                        per = min(per, inv.timeout_s)
                    inv.csv_dir.mkdir(parents=True, exist_ok=True)
                    with open(log, "ab") as lf:
                        lf.write(f"== {inv.label}: {json.dumps(inv.argv)}\n".encode("utf-8"))
                    offset = log.stat().st_size
                    res = run_tool(inv.argv, cwd=exe.parent, log_path=log, timeout_s=per,
                                   stdout_path=inv.stdout)
                    csvs = [p for p in self.output_files(inv.csv_dir) if str(p) not in mapped]
                    counts: dict[str, int] = {}
                    for c in csvs:
                        mapped.add(str(c))
                        rel = _rel(c, ctx.case_dir)
                        if not self.maps(c):
                            outputs.append(declare_file(c, self.output_format(c)))
                            continue
                        n, records = self._map_into(c, rel, item, host, out, notes, clock)
                        n_rows += n
                        counts[c.name] = counts.get(c.name, 0) + records
                        outputs.append(declare_file(c, self.output_format(c), rows=records))
                    if sum(counts.values()) or res.timed_out or res.error is not None:
                        break
                    # no record read: the step may repair the input and run once more
                    remaining = deadline - time.monotonic()
                    try:
                        retry, more, hook_failed = self.on_no_records(
                            inv, _tail(log, offset, n=10**6), ctx, log=log, retried=retried,
                            timeout_s=max(_MIN_INVOCATION_S, remaining))
                    except Exception as e:  # noqa: BLE001 - a hook must never fail the step
                        retry, more, hook_failed = None, [f"{self.tool}: {type(e).__name__}: {e}"], True
                    notes.extend(more)
                    remaining = deadline - time.monotonic()
                    if retry is None or retried:
                        break
                    if remaining <= 0:
                        hook_failed = True
                        notes.append(f"{self.tool}: no time left in the step's tool budget to run {retry.label}")
                        break
                    inv, retried = retry, True
                failed_before = failed
                if res.returncode == 0 and not res.timed_out and res.error is None and csvs:
                    try:
                        notes.extend(self.after_invocation(inv, counts))
                    except Exception:  # noqa: BLE001 - a note must never fail the step
                        pass
                    errors = [x for x in _tail(log, offset, n=10**6).split(" / ") if _EZ_ERROR.search(x)]
                    if errors:  # some inputs failed, the rest were parsed (their rows are kept)
                        notes.append(f"{self.tool} reported {len(errors)} error(s) on {inv.label} and parsed "
                                     f"the rest; first: {errors[0][:300]}")
                if (res.returncode == 0 and not res.timed_out and res.error is None and not csvs
                        and _EZ_ERROR.search(_tail(log, offset, n=10**6))):
                    # an EZ tool that caught an exception (a hive that is not a hive) still exits 0
                    failed += 1
                    notes.append(f"{self.tool} reported an error on {inv.label} and wrote no CSV; "
                                 f"log tail: {_tail(log, offset)}")
                elif res.timed_out:
                    failed += 1
                    notes.append(f"{self.tool} timed out after {per:.0f}s on {inv.label}; "
                                 f"log tail: {_tail(log, offset)}")
                elif res.error is not None:
                    failed += 1
                    notes.append(f"{self.tool} could not start on {inv.label}: {res.error}")
                elif res.returncode != 0:
                    failed += 1
                    notes.append(f"{self.tool} exited {res.returncode} on {inv.label}; "
                                 f"log tail: {_tail(log, offset)}")
                if hook_failed and failed == failed_before:
                    failed += 1  # the hook's note says why (a limitation)
            # wanted ez keys that got no invocation (MFTECmd: $MFT without $J, or the reverse): the
            # Dissect plugins of those keys run here, into the same rows file
            gap_missing = False
            try:
                gap = self.uncovered_keys(invs, ctx)
            except Exception:  # noqa: BLE001 - a hook must never fail the step
                gap = []
            if gap:
                g_rows, g_notes, g_empty, g_logs = self._dissect_gap(item, ctx, gap, host, out)
                n_rows += g_rows
                notes.extend(g_notes)
                gap_missing = g_empty
                outputs.extend(g_logs)
        # an invocation that exited 0 without a CSV found nothing to parse (not a failure)
        if failed:
            status = "partial" if n_rows else "failed"
        else:
            status = "done"
            if not n_rows:
                note = self.no_data_note(outputs)
                if note:
                    notes.append(note)
            if gap_missing:
                status = "partial"  # an artifact nobody parsed (see the note)
        if len(invs) > 1:
            notes.append(f"{len(invs)} {self.tool} invocations; the command shown is the first")
        return StepOutput(status, rows_file, {"host": host, "raw_dir": str(raw_dir), "engine": self.engine}, notes,
                          tool=self.tool, tool_version=st.version, command=list(invs[0].argv),
                          outputs=[declare_file(rows_file, "jsonl", rows=n_rows), *outputs,
                                   declare_file(log, "text")],
                          log_file=log)

    def _fallback(self, item, ctx: StepContext, wanted: list[str], host: str, why: str,
                  unavailable: bool, raw_dir: Path, tool_version: str) -> StepOutput:
        """Dissect in-process for the wanted keys set to ``ez`` (a ``both`` key is already parsed by
        its dissect_<group> step: running its plugins here too would load every record twice)."""
        settings = ctx.settings
        ez_keys = [k for k in wanted if engine_for(k, settings) == "ez"]
        both_keys = [k for k in wanted if engine_for(k, settings) == "both"]
        plugins = [p for k in ez_keys for p in ENGINE_KEYS[k][2]]
        no_plugin = [k for k in ez_keys if not ENGINE_KEYS[k][2]]
        notes: list[str] = []
        if plugins:
            notes.append(f"{why}; parsed with Dissect plugins {', '.join(plugins)} instead")
        elif unavailable or not no_plugin:
            notes.append(why)
        for k in no_plugin:
            lead = f"{self.tool} unavailable" if unavailable else why
            notes.append(f"{lead} and Dissect has no {k} plugin: {_HUMAN.get(k, k)} not parsed")
        for k in both_keys:
            steps = self._group_steps([k], settings)
            by = f"the {', '.join(steps)} step{'s' if len(steps) > 1 else ''}" if steps else "no dissect_<group> step"
            notes.append(f"artifact_engine both for {k}: parsed with Dissect by {by}, not again here")
        rows_file = ctx.work_dir / "rows.jsonl"
        artifacts = {"host": host, "raw_dir": str(raw_dir), "engine": "dissect-fallback"}
        if not plugins:
            rows_file.write_text("", encoding="utf-8")
            return StepOutput("done", rows_file, artifacts, notes, tool=self.tool, tool_version=tool_version,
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
            with rows_file.open("w", encoding="utf-8", newline="\n") as out, \
                    plugin_log.open("w", encoding="utf-8", errors="replace", newline="\n") as plog:
                total, states, pnotes = dw._run_plugins(target, plugins, item.evidence_id, host, out, plog)
            status, pnotes = dw.plugins_status(total, states, plugins, pnotes)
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
                yield self.row(evidence_id=evidence_id, host=host, artifact="prefetch.run",
                               csv_rel=csv_rel, line=line, rec=rec, ts=parse_ts(rec.get("RunTime")),
                               process=exe, event_type="execution", message=f"prefetch.run: {exe} ran")
                continue
            rec = dict(rec)
            for col in ("FilesLoaded", "Directories"):
                if col in rec:
                    rec[col] = _truncate(rec[col])
            # SourceFilename is the host path of the copy in 02_extracted: row() gives object_path as
            # the path in the image (the raw value stays in extra)
            yield self.row(evidence_id=evidence_id, host=host, artifact="prefetch",
                           csv_rel=csv_rel, line=line, rec=rec, ts=parse_ts(rec.get("LastRun")),
                           process=exe, object_path=rec.get("SourceFilename"), event_type="prefetch",
                           message=(f"prefetch: {exe} run_count={rec.get('RunCount') or ''} "
                                    f"last_run={rec.get('LastRun') or ''}"))
