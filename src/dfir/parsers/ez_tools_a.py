"""EZ tool steps for event logs, the NTFS metadata files, Amcache, the AppCompatCache and the
registry: EvtxECmd, MFTECmd, AmcacheParser, AppCompatCacheParser and RECmd.

Each is an ``EzStep`` (``dfir.parsers.ez_step``): the framework runs the tool on the files in
``02_extracted/<label>`` (argv from the registry entry's ``run.args``), keeps its CSVs under
``03_parsed/<label>/ez/<Tool>/`` and falls back to Dissect when the tool cannot run. These classes
only add what is particular to a tool: its invocations, argv changes and the CSV -> row mapping.
``extra`` always keeps every non-empty column as read (one long column is cut, as noted)."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterator

from dfir.eztools.catalog import engine_for
from dfir.parsers.ez_step import _TRUNCATED, EzStep, Invocation, _clear_csvs, _rel, degraded
from dfir.pipeline.base import StepContext, StepOutput, register
from dfir.toolreg.argv import fill_args, set_flag
from dfir.toolreg.csvrows import image_path, parse_ts
from dfir.toolreg.status import tool_status

_PAYLOAD_MAX = 8000  # EvtxECmd's Payload column (the event XML as JSON) kept in extra
_VALUE_MAX = 500  # RECmd ValueData shown in a row message
# a hive under a user profile, by its path in the image
_USER_HIVE = re.compile(r"^[A-Za-z]:\\Users\\([^\\]+)\\", re.IGNORECASE)


def _cut(value: str | None, n: int) -> str | None:
    if value is not None and len(value) > n:
        return value[:n] + _TRUNCATED
    return value


def image_user(path: str | None, extract_dir) -> str | None:
    """The profile name of a file the tool read from ``02_extracted`` under ``<drive>/Users/<name>/``
    (taken from the path in the image only: the case folder itself may be under C:\\Users)."""
    if not path or not extract_dir:
        return None
    in_image = image_path(path, extract_dir)
    m = _USER_HIVE.match(in_image) if in_image and in_image != path else None
    return m.group(1) if m else None


def _snake(text: str | None) -> str:
    """``ProgramEntries`` -> ``program_entries``, ``Program Execution`` -> ``program_execution``."""
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text or "")
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_").lower()


@register
class EzEvtxECmd(EzStep):
    """EvtxECmd on the event logs dissect_evtx_extract copied to ``<drive>/Windows/System32/winevt/
    Logs``: one row per event, with the event maps' description and payload columns."""

    name = "ez_evtxecmd"
    tool = "EvtxECmd"

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        for line, rec in self.read_csv(csv_path):
            rec = dict(rec)
            if "Payload" in rec:
                rec["Payload"] = _cut(rec["Payload"], _PAYLOAD_MAX)
            channel = rec.get("Channel") or ""
            event_id = rec.get("EventId") or ""
            parts = [rec.get(k) for k in ("MapDescription", *(f"PayloadData{i}" for i in range(1, 7)))]
            parts = [p for p in parts if p]
            message = f"{channel} {event_id}:" + (" " + " | ".join(parts) if parts else "")
            # SourceFile is the host path of the copy: row() gives object_path as the path in the image
            yield self.row(evidence_id=evidence_id, host=rec.get("Computer") or host, artifact="evtx",
                           csv_rel=csv_rel, line=line, rec=rec, ts=parse_ts(rec.get("TimeCreated")),
                           event_type=f"{channel}:{event_id}", user=rec.get("UserName"),
                           process=rec.get("ExecutableInfo"), object_path=rec.get("SourceFile"),
                           message=message)


def _ntfs_path(parent: str | None, name: str | None, drive: str | None) -> str | None:
    """MFTECmd's ``ParentPath`` (``.`` is the volume root) and a name as the path in the image:
    ``.\\Users\\x`` + ``a.exe`` on drive C -> ``C:\\Users\\x\\a.exe``. Without a parent path (a $J
    parsed without its $MFT) the name alone."""
    parent = parent or ""
    if drive and (parent == "." or parent.startswith(".\\")):
        parent = f"{drive}:" + parent[1:]
    if not parent:
        return name or None
    if not name:
        return parent
    return parent.rstrip("\\") + "\\" + name


@register
class EzMFTECmd(EzStep):
    """MFTECmd on each drive's ``$MFT`` (``<drive>/mft/mft.csv``, artifact ``mft``) and
    ``$Extend/$J`` (``<drive>/usn/usnjrnl.csv``, artifact ``usnjrnl``; with ``-m <$MFT> --mno`` when
    the drive's $MFT was extracted, for the parent paths without writing the $MFT again). Each runs
    only when its artifact_engine key is ez or both."""

    name = "ez_mftecmd"
    tool = "MFTECmd"

    def invocations(self, exe: Path, inputs: list[Path], out_dir: Path, ctx: StepContext) -> list[Invocation]:
        entry = self._entry(ctx.settings)
        wanted = set(self._wanted(ctx.settings))
        base = Path(ctx.extract_dir)
        by_drive: dict[str, dict[str, Path]] = {}
        for p in inputs:
            try:
                parts = [x.lower() for x in p.relative_to(base).parts]
            except ValueError:
                continue
            kind = {("$mft",): "mft", ("$extend", "$j"): "usnjrnl"}.get(tuple(parts[1:]))
            if kind:
                by_drive.setdefault(p.relative_to(base).parts[0], {})[kind] = p
        out: list[Invocation] = []
        for drive in sorted(by_drive):
            files = by_drive[drive]
            for kind, sub in (("mft", "mft"), ("usnjrnl", "usn")):
                if kind not in wanted or kind not in files:
                    continue
                csv_dir = out_dir / drive / sub
                argv = fill_args(entry.run.args, exe=exe, out_dir=csv_dir, name=kind, input=files[kind])
                if kind == "usnjrnl" and "mft" in files:
                    at = argv.index("-f") + 2
                    argv[at:at] = ["-m", os.path.abspath(files["mft"]), "--mno"]
                argv = self.extra_args(argv, ctx=ctx, exe=exe)
                out.append(Invocation(argv, csv_dir, _rel(files[kind], base), [files[kind]]))
        return out

    def uncovered_keys(self, invs: list[Invocation], ctx: StepContext) -> list[str]:
        """The wanted ``ez`` keys (mft, usnjrnl) no invocation was built for: the extraction has no
        file of that kind (a $MFT without $Extend/$J, or the reverse)."""
        covered = set()
        for inv in invs:
            try:
                covered.add(Path(inv.argv[inv.argv.index("--csvf") + 1]).stem)
            except (ValueError, IndexError):
                pass
        return [k for k in self._wanted(ctx.settings)
                if engine_for(k, ctx.settings) == "ez" and k not in covered]

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        drive = csv_path.parent.parent.name  # <raw>/<drive>/{mft,usn}/<name>.csv
        drive = drive.upper() if len(drive) == 1 and drive.isalpha() else None
        usn = csv_path.name.lower().startswith("usnjrnl")
        for line, rec in self.read_csv(csv_path):
            if usn:
                name = rec.get("Name") or ""
                reasons = rec.get("UpdateReasons") or ""
                yield self.row(evidence_id=evidence_id, host=host, artifact="usnjrnl", csv_rel=csv_rel,
                               line=line, rec=rec, ts=parse_ts(rec.get("UpdateTimestamp")),
                               object_path=_ntfs_path(rec.get("ParentPath"), name, drive), action=reasons,
                               message=f"usnjrnl: {name} {reasons}")
                continue
            path = _ntfs_path(rec.get("ParentPath"), rec.get("FileName"), drive)
            created = rec.get("Created0x10") or ""
            modified = rec.get("LastModified0x10") or ""
            yield self.row(evidence_id=evidence_id, host=host, artifact="mft", csv_rel=csv_rel, line=line,
                           rec=rec, ts=None, ts_from=("Created0x10", "LastModified0x10"), object_path=path,
                           message=(f"mft: {path or ''} created={created} modified={modified} "
                                    f"size={rec.get('FileSize') or ''} in_use={rec.get('InUse') or ''}"))


@register
class EzAmcacheParser(EzStep):
    """AmcacheParser on each drive's Amcache.hve: one CSV per kind of entry
    (``amcache_<Kind>.csv``), artifact ``amcache.<kind in snake case>``."""

    name = "ez_amcacheparser"
    tool = "AmcacheParser"
    csv_name = "amcache"

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        stem = csv_path.stem
        prefix = self.csv_name + "_"
        kind = stem[len(prefix):] if stem.lower().startswith(prefix) else stem
        artifact = f"amcache.{_snake(kind) or 'other'}"
        for line, rec in self.read_csv(csv_path):
            full = rec.get("FullPath") or ""
            name = rec.get("Name") or ""
            yield self.row(evidence_id=evidence_id, host=host, artifact=artifact, csv_rel=csv_rel, line=line,
                           rec=rec, ts=None,
                           ts_from=("FileKeyLastWriteTimestamp", "KeyLastWriteTimestamp", "LinkDate"),
                           object_path=full or None, process=name or None,
                           message=f"{artifact}: {full or name} sha1={rec.get('SHA1') or ''}")


@register
class EzAppCompatCacheParser(EzStep):
    """AppCompatCacheParser on each drive's SYSTEM hive (every control set; a dirty hive's
    SYSTEM.LOG1/LOG2 next to it are replayed: no ``--nl``), artifact ``shimcache``."""

    name = "ez_appcompatcacheparser"
    tool = "AppCompatCacheParser"
    csv_name = "shimcache"

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        for line, rec in self.read_csv(csv_path):
            path = rec.get("Path") or ""
            yield self.row(evidence_id=evidence_id, host=host, artifact="shimcache", csv_rel=csv_rel, line=line,
                           rec=rec, ts=parse_ts(rec.get("LastModifiedTimeUTC")), object_path=path or None,
                           message=(f"shimcache: {path} position={rec.get('CacheEntryPosition') or ''} "
                                    f"executed={rec.get('Executed') or ''}"))


@register
class EzRECmd(EzStep):
    """RECmd once over the whole extraction (it finds the hives itself) with the batch file
    ``settings.ez_recmd_batch`` from its BatchExamples folder: ``recmd.csv``, one row per value the
    batch reports, artifact ``registry.<Category in snake case>``. The detail CSVs of its plugins
    (``<csv>/<timestamp>/recmd_<Plugin>.csv``) are kept raw: their values are in recmd.csv too."""

    name = "ez_recmd"
    tool = "RECmd"
    whole_extract = True

    @staticmethod
    def _batch(exe: Path, settings) -> Path:
        return Path(os.path.abspath(Path(exe).parent / "BatchExamples" / str(settings.ez_recmd_batch)))

    def extra_key(self, settings) -> str:
        return str(getattr(settings, "ez_recmd_batch", "") or "")

    def extra_args(self, argv: list[str], *, ctx: StepContext, exe: Path) -> list[str]:
        return set_flag(argv, "--bn", str(self._batch(exe, ctx.settings)))

    def _missing_batch(self, ctx: StepContext) -> tuple[Path, str] | None:
        """(batch path, tool version) when RECmd would run but the batch file is not there."""
        if not self._wanted(ctx.settings):
            return None
        st = tool_status(self.tool, ctx.settings)
        if not st.available or st.exe is None:
            return None
        roots = self._roots(ctx)
        if not roots or not self.inputs(ctx, roots):
            return None
        batch = self._batch(st.exe, ctx.settings)
        return None if batch.is_file() else (batch, st.version)

    def run(self, item, ctx: StepContext) -> StepOutput:
        try:
            missing = self._missing_batch(ctx)
        except Exception:  # noqa: BLE001 - the framework's run() reports a broken status or registry
            missing = None
        if missing is None:
            return super().run(item, ctx)
        # RECmd is there but cannot run as configured: the Dissect fallback for the registry key's
        # plugins (partial: RECmd's batch output is missing; failed when Dissect finds nothing either)
        batch, version = missing
        raw_dir = self._raw_dir(ctx)
        _clear_csvs(raw_dir)  # an earlier run's CSVs are not this run's output
        why = (f"RECmd batch {ctx.settings.ez_recmd_batch} not found in BatchExamples ({batch.parent}): "
               f"set ez_recmd_batch to one of its .reb files")
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        out = degraded(self._fallback(item, ctx, self._wanted(ctx.settings), item.host or "", why, False,
                                      raw_dir, version))
        out.artifacts = {**(out.artifacts or {}), "missing_batch": str(ctx.settings.ez_recmd_batch)}
        return out

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        reader = self.read_csv(csv_path)
        if csv_path.name.lower() != f"{self.csv_name}.csv":
            for _ in reader:  # a plugin's detail CSV: counted, kept raw
                pass
            return
        extract_dir = self.__dict__.get("_extract_dir")
        for line, rec in reader:
            hive = rec.get("HivePath") or ""
            key = rec.get("KeyPath") or ""
            category = _snake(rec.get("Category"))
            value = (rec.get("ValueData") or "")[:_VALUE_MAX]
            yield self.row(evidence_id=evidence_id, host=host, artifact=f"registry.{category or 'other'}",
                           csv_rel=csv_rel, line=line, rec=rec, ts=parse_ts(rec.get("LastWriteTimestamp")),
                           user=image_user(hive, extract_dir),
                           object_path=(f"{hive}\\{key}" if hive and key else hive or key) or None,
                           message=(f"registry: {rec.get('Description') or ''} {key} "
                                    f"{rec.get('ValueName') or ''}={value}"))
