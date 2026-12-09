"""The generic registry-tool step: runs one tool-registry entry with ``pipeline: true`` (built-in or a
user's ``config/tools`` entry) on the files extract_triage copied into ``02_extracted/<label>/``.

The playbook's ``registry_tool`` step expands over ``settings.registry_pipeline_tools`` (derived from
the registry when the settings load) into one ``tool_<slug>`` step per entry; ``params["plugins"][0]``
is the registry name. The step finds its inputs with the entry's ``run.inputs`` globs under each
drive root (``dir``: one run per folder holding inputs; ``file`` / ``each_file``: one per file), builds
each argv with ``tool_run.build_argv`` (the registry template, never a shell string) and runs the
tool through the EZ step machinery (``EzStep._run_tool``: step deadline, ``run.timeout_s`` per run,
process-tree kill, rows kept and ``partial`` on a timeout or a non-zero exit, log tail in the note).
Raw output goes to ``03_parsed/<label>/tools/<name>/<n>/`` and is mapped by the entry's ``output``:
``csv`` (``CsvReader``), ``jsonl`` (one object per line), ``json`` (the list at the ``records`` dotted
path) or ``raw`` (files declared, no rows). An unavailable tool is a note, never a failure."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from fnmatch import fnmatch
from pathlib import Path
from typing import Iterator

from dfir.activity import declare_file
from dfir.agents.tool_run import _files, _format, _remove_scratch, build_argv
from dfir.intake.manifest import EvidenceItem
from dfir.parsers.ez_step import EzStep, Invocation, _rel
from dfir.pipeline.base import StepContext, StepOutput, register
from dfir.toolreg.argv import with_temp
from dfir.toolreg.registry import _plain, load_registry
from dfir.toolreg.status import tool_status

_FIELDS = ("user", "process", "object_path", "action", "src_ip", "dst_ip", "message")
_EXT = {"csv": ".csv", "json": ".json", "jsonl": ".jsonl"}
_JSON_MAX = 256 << 20  # a json output larger than this is kept, not parsed (one document in memory)
_TEMPLATE = re.compile(r"\{([^{}]*)\}")


class _Counts:
    """What ``_map_into`` reads after mapping a json/jsonl file (as a ``CsvReader`` gives it)."""

    def __init__(self) -> None:
        self.rows = 0
        self.bad = 0


def _text(value) -> str:
    """A record value as text for a row field or a message template ('' for None)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _lookup(rec: dict, col: str):
    """``rec[col]``, else the dotted path ``a.b.c`` into nested objects; None when absent."""
    if col in rec:
        return rec[col]
    cur = rec
    for part in col.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


@register
class RegistryTool(EzStep):
    """One ``pipeline: true`` registry tool (``params["plugins"][0]``)."""

    name = "registry_tool"
    tool = ""
    engine = "registry"

    def _bind(self, params) -> None:
        plugins = (params or {}).get("plugins") or []
        if not plugins or not isinstance(plugins[0], str):
            raise ValueError("registry_tool needs params plugins = [<registry tool name>]")
        self.tool = plugins[0]

    @property
    def _spec(self):
        return self.__dict__.get("_output")

    # --- EzStep hooks ----------------------------------------------------------------------------

    def _raw_dir(self, ctx: StepContext) -> Path:
        folder = self.tool if _plain(self.tool) else "_" + self.tool  # never a device name (CON, NUL)
        return (ctx.parsed_dir or ctx.work_dir / "raw") / "tools" / folder

    def invocations(self, exe: Path, inputs: list[Path], out_dir: Path, ctx: StepContext) -> list[Invocation]:
        """``dir``: one run per folder holding inputs; ``file`` / ``each_file``: one per input file.
        Run ``n`` writes into ``out_dir/<n>``."""
        entry = self._entry(ctx.settings)
        mode = entry.run.input_flag_mode
        units: list[Path] = []
        if mode == "dir":
            for p in inputs:
                if p.parent not in units:
                    units.append(p.parent)
        else:
            units = list(inputs)
        out: list[Invocation] = []
        for n, unit in enumerate(units, 1):
            folder = out_dir / str(n)
            argv = build_argv(entry, Path(exe), unit, folder, None, batch_dir=None)
            argv = with_temp(argv, entry.name, ctx.work_dir / "tmp")
            covered = [p for p in inputs if p.parent == unit] if mode == "dir" else [unit]
            out.append(Invocation(argv, folder, _rel(unit, ctx.extract_dir), covered,
                                  stdout=folder / entry.run.stdout if entry.run.stdout else None,
                                  timeout_s=entry.run.timeout_s))
        return out

    def output_files(self, folder: Path) -> list[Path]:
        """Every regular file the run wrote (a link or junction the tool made is never followed)."""
        files, links = _files(folder)
        if links:
            self.__dict__["_links"] = self.__dict__.get("_links", 0) + links
        return sorted(files, key=lambda p: str(p).lower())

    def maps(self, path: Path) -> bool:
        spec = self._spec
        if spec is None or spec.format == "raw":
            return False
        if spec.glob:
            # the path inside the run's own folder (<raw>/<n>/...); "**/" also matches at the top
            try:
                rel = "/".join(path.relative_to(self.__dict__["_raw"]).parts[1:])
            except (KeyError, ValueError):
                rel = path.name
            pats = [spec.glob, spec.glob[3:]] if spec.glob.startswith("**/") else [spec.glob]
            return any(fnmatch(rel, p) for p in pats)
        return path.suffix.lower() == _EXT[spec.format]

    def output_format(self, path: Path) -> str:
        return self._spec.format if self.maps(path) else _format(path)

    def map_file(self, path: Path, rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        fmt = self._spec.format
        if fmt == "csv":
            for line, rec in self.read_csv(path):
                yield self._row(rec, evidence_id, host, rel, line)
        elif fmt == "jsonl":
            yield from self._jsonl(path, rel, evidence_id, host)
        elif fmt == "json":
            yield from self._json(path, rel, evidence_id, host)

    def no_data_note(self, outputs: list) -> str | None:
        if self._spec is not None and self._spec.format == "raw":
            return (f"raw output only (output format raw): {len(outputs)} file(s) of {self.tool} kept "
                    f"and hashed, no rows")
        return super().no_data_note(outputs)

    # --- mapping ---------------------------------------------------------------------------------

    def _row(self, rec: dict, evidence_id: str, host: str, rel: str, line: int) -> dict:
        spec = self._spec
        kw: dict = {}
        for f in _FIELDS:
            v = spec.fields.get(f)
            if not v:
                continue
            if "{" in v:  # a template: {Col} -> the column's value, unknown names -> ''
                kw[f] = _TEMPLATE.sub(lambda m: _text(_lookup(rec, m.group(1))), v) or None
            else:
                kw[f] = _text(_lookup(rec, v)) or None
        ts_kw = {"ts": None, "ts_from": list(spec.ts)} if spec.ts else {"ts": None}
        return self.row(evidence_id=evidence_id, host=host, artifact=spec.artifact or self.tool.lower(),
                        csv_rel=rel, line=line, rec=rec, ref_prefix="tool", **ts_kw, **kw)

    def _counts(self, path: Path) -> _Counts:
        c = _Counts()
        self.__dict__.setdefault("_readers", {})[str(path)] = c
        return c

    def _jsonl(self, path: Path, rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        counts = self._counts(path)
        with open(path, "rb") as fh:
            for n, raw in enumerate(fh, 1):
                text = raw.decode("utf-8", errors="replace")
                if n == 1:
                    text = text.lstrip("﻿")
                if not text.strip():
                    continue
                try:
                    rec = json.loads(text)
                except ValueError:
                    counts.bad += 1
                    continue
                counts.rows += 1
                yield self._row(rec if isinstance(rec, dict) else {"value": rec}, evidence_id, host, rel, n)

    def _json(self, path: Path, rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        counts = self._counts(path)
        size = path.stat().st_size
        if size > _JSON_MAX:
            raise ValueError(f"not mapped: {size} bytes is more than the {_JSON_MAX} bytes a json output "
                             f"may have to be read into rows; the file is kept and declared")
        data = json.loads(path.read_bytes().decode("utf-8", errors="replace").lstrip("﻿"))
        where = self._spec.records or ""
        if where:
            for part in where.split("."):
                if not isinstance(data, dict) or part not in data:
                    raise ValueError(f"no records at {where!r}")
                data = data[part]
        records = data if isinstance(data, list) else [data]
        for i, rec in enumerate(records):
            counts.rows += 1
            row = self._row(rec if isinstance(rec, dict) else {"value": rec}, evidence_id, host, rel, i + 1)
            row["raw_ref"] = f"{evidence_id}:tool:{self.tool}:{rel}#{where}[{i}]"
            yield row

    # --- runner hooks ----------------------------------------------------------------------------

    def resume_key(self, item, settings, params=None) -> str:
        """Name, version, exe sha256, data fingerprint and a hash of the run and output specs."""
        self._bind(params)
        st = tool_status(self.tool, settings)
        entry = load_registry(settings).get(self.tool)
        if not st.available or entry is None:
            return f"tool:{self.tool}:unavailable:{st.reason}"
        spec = json.dumps({"run": dataclasses.asdict(entry.run) if entry.run else None,
                           "output": dataclasses.asdict(entry.output) if entry.output else None},
                          sort_keys=True, default=str)
        digest = hashlib.sha256(spec.encode("utf-8")).hexdigest()
        return f"tool:{self.tool}:{st.version}:{st.exe_sha256[:16]}:{st.data_fingerprint[:16]}:{digest[:16]}"

    def describe(self, item, ctx) -> dict:
        """Tool, version and command, known before the step runs (kept if it is killed)."""
        try:
            self._bind(ctx.params)
            st = tool_status(self.tool, ctx.settings)
            if st.available and st.exe is not None:
                inputs = self.inputs(ctx, self._roots(ctx))
                invs = self.invocations(st.exe, inputs, self._raw_dir(ctx), ctx) if inputs else []
                if invs:
                    return {"tool": self.tool, "tool_version": st.version, "command": list(invs[0].argv)}
            return {"tool": self.tool, "tool_version": st.version, "command": []}
        except Exception:  # noqa: BLE001 - describe never fails a step
            return {"tool": self.tool or self.name, "tool_version": "", "command": []}

    # --- run -------------------------------------------------------------------------------------

    def _nothing(self, ctx: StepContext, host: str, raw_dir: Path, version: str, notes: list[str]) -> StepOutput:
        rows_file = ctx.work_dir / "rows.jsonl"
        rows_file.write_text("", encoding="utf-8")
        return StepOutput("done", rows_file, {"host": host, "raw_dir": str(raw_dir), "engine": self.engine},
                          notes, tool=self.tool, tool_version=version,
                          outputs=[declare_file(rows_file, "jsonl", rows=0)])

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        try:
            self._bind(ctx.params)
        except ValueError as e:
            return StepOutput("failed", None, notes=[str(e)], tool=self.name)
        self.__dict__["_extract_dir"] = ctx.extract_dir
        self.__dict__["_links"] = 0
        self.__dict__["_outside"] = 0
        out = self._run_registry(item, ctx)
        note = self.outside_note()
        if note:
            out.notes = [note, *out.notes]
        return out

    def _run_registry(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        settings = ctx.settings
        host = item.host or ""
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        raw_dir = self._raw_dir(ctx)
        self.__dict__["_raw"] = raw_dir
        notes: list[str] = []
        left = _remove_scratch(raw_dir)  # the raw folder holds this step's latest output only
        if left:
            notes.append(f"the earlier output in {_rel(raw_dir, ctx.case_dir)} could not be removed ({left})")
        st = None
        try:
            st = tool_status(self.tool, settings)
            if not st.available or st.exe is None:
                return self._nothing(ctx, host, raw_dir, st.version,
                                     [*notes, f"{self.tool} unavailable ({st.reason}: {st.detail})"])
            entry = self._entry(settings)
            if not entry.pipeline or entry.output is None:
                raise ValueError(f"{self.tool} is not a pipeline tool (pipeline: true with an output block)")
            self.__dict__["_output"] = entry.output
            roots = self._roots(ctx)
            inputs = self.inputs(ctx, roots) if roots else []
            invs = self.invocations(st.exe, inputs, raw_dir, ctx) if inputs else []
        except Exception as e:  # noqa: BLE001 - a broken registry entry is a limitation, not an abort
            return StepOutput("failed", None, {"host": host, "engine": self.engine},
                              [*notes, f"{self.tool} could not be run: {type(e).__name__}: {e}"],
                              tool=self.tool, tool_version=st.version if st else "")
        if not invs:
            return self._nothing(ctx, host, raw_dir, st.version, [*notes, f"no {self.tool} input in 02_extracted"])
        out = self._run_tool(item, ctx, st, invs, host, raw_dir)
        links = self.__dict__.get("_links", 0)
        if links:
            notes.append(f"{links} link(s) {self.tool} made in its output folder were not followed")
        out.notes = [*notes, *out.notes]
        return out
