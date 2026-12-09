"""EZ tool steps for user activity, the recycle bin, SRUM and SQLite databases: LECmd, JLECmd,
SBECmd, RBCmd, SrumECmd, SQLECmd, WxTCmd and RecentFileCacheParser.

Each is an ``EzStep`` (``dfir.parsers.ez_step``): the framework runs the tool on the files in
``02_extracted/<label>`` (argv from the registry entry's ``run.args``), keeps its CSVs under
``03_parsed/<label>/ez/<Tool>/`` and falls back to Dissect when the tool cannot run. These classes
add only what is particular to a tool: its invocations, argv changes, the SRUM repair and the
CSV -> row mapping. ``extra`` always keeps every non-empty column as read."""
from __future__ import annotations

import os
import re
import shutil
import stat
from pathlib import Path
from typing import Iterator

from dfir.eztools.catalog import engine_for
from dfir.parsers import dissect_windows as dw
from dfir.parsers.ez_step import EzStep, Invocation, _rel, _truncate
from dfir.parsers.ez_tools_a import _snake, image_user
from dfir.pipeline.base import StepContext, register
from dfir.toolreg.argv import fill_args, insert_after, set_flag, with_temp
from dfir.toolreg.csvrows import image_path, parse_ts
from dfir.toolreg.proc import ToolRun, run_tool

_ESENTUTL_TIMEOUT_S = 1800  # replaying SRUM's transaction logs on a copy
# what SrumECmd prints when it cannot open a dirty database: the ESE error in the exception message,
# or the older SrumECmd's "the database is dirty" hint (the current one prints "if it was still dirty"
# after ANY processing error, so that alone is not a sign)
_DIRTY = re.compile(r"DirtyShutdown|dirty shutdown|database is dirty|not shut ?down cleanly", re.IGNORECASE)
_SID = re.compile(r"[\\/](S-1-\d+(?:-\d+)+)[\\/]", re.IGNORECASE)
_SRUM_CSV = re.compile(r"^(?:\d{14}_)?SrumECmd_(.+?)_Output$", re.IGNORECASE)
# the counters shown in a SRUM row's message, per kind of table
_SRU_COUNTERS = {
    "network_usages": ("BytesReceived", "BytesSent"),
    "network_connections": ("ConnectedTime", "ConnectStartTime", "ProfileName"),
    "app_resource_use_info": ("ForegroundBytesRead", "ForegroundBytesWritten", "BackgroundBytesRead",
                              "BackgroundBytesWritten"),
    "push_notifications": ("NotificationType", "PayloadSize"),
    "energy_usage": ("EventTimestamp", "StateTransition", "ChargeLevel"),
    "app_timeline_provider": ("EndTime", "DurationMs", "InFocusS", "UserInputS"),
    "vfuprov": ("StartTime", "EndTime", "Duration"),
    "processor_time": ("ProcessorTime",),
    "size_in_bytes": ("SizeInBytes",),
    "total_used": ("Total", "Used"),
    "network_bytes": ("BytesReceived", "BytesSent"),
}
# SQLECmd: a timestamp column (the first one holding a time is used); a map id ending a CSV name;
# a browser map (CSVPrefix)
_SQL_TS = re.compile(r"(last.?visit|visit.?time|date|time|created|modified)", re.IGNORECASE)
_SQL_MAP_ID = re.compile(r"_[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12,}$", re.IGNORECASE)
_SQL_BROWSER = re.compile(r"chrom|edge|firefox|mozilla", re.IGNORECASE)
# the ActivitiesCache map (CSVPrefix Windows; ActivitiesCacheDB, ActivityOperation, ActivityPackageId),
# by its map id or its names
_SQL_TIMELINE = re.compile(r"d0022b46-3896-4b9f-a9e5-499241eba806|^(?:\d{14}_)?Windows_Activit",
                           re.IGNORECASE)
# WxTCmd: <yyyyMMddHHmmss>[_<user>]_<table>.csv
_WXT_CSV = re.compile(r"^\d{14}(?:_(?P<user>.*?))?_(?P<kind>Activity_PackageIDs|ActivityPackageIds?|"
                      r"ActivityOperations|Activity)$", re.IGNORECASE)
_WXT_LONG = ("Payload", "ClipboardPayload", "ClipboardText")


def _base_name(path: str | None) -> str:
    return re.split(r"[\\/]", path)[-1] if path else ""


def _run_esentutl(folder: Path, log: Path, timeout_s: float) -> ToolRun:
    """``esentutl /r sru /i`` in ``folder`` (a copy of the sru folder): replays SRUM's transaction
    logs into the copy's SRUDB.dat. Output goes to the step's log."""
    exe = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "esentutl.exe")
    with open(log, "ab") as lf:
        lf.write(f"== esentutl /r sru /i in {folder}\n".encode("utf-8"))
    return run_tool([exe, "/r", "sru", "/i"], cwd=Path(folder), log_path=log, timeout_s=timeout_s)


# the esentutl runner (module level so tests can replace it; never runs on 02_extracted)
ESENTUTL = _run_esentutl


def _with_temp(argv: list[str], ctx: StepContext, tool: str) -> list[str]:
    """``--temp <work>/tmp`` for a ``TEMP_COPY_TOOLS`` tool (SrumECmd, SQLECmd, WxTCmd): they open a
    copy of each database they read (with its logs / -wal) in a ``Temp`` folder next to their exe
    unless told otherwise; the copy of evidence stays in the step's work dir (and parallel steps never
    share a folder)."""
    return with_temp(argv, tool, Path(ctx.work_dir) / "tmp")


def _force_remove(func, path, _exc) -> None:
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    func(path)


@register
class EzLECmd(EzStep):
    """LECmd once over the whole extraction (it recurses and takes every ``*.lnk``):
    ``lecmd.csv``, one row per shortcut, artifact ``lnk``."""

    name = "ez_lecmd"
    tool = "LECmd"
    whole_extract = True

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        extract_dir = self.__dict__.get("_extract_dir")
        for line, rec in self.read_csv(csv_path):
            src = rec.get("SourceFile") or ""
            target = rec.get("LocalPath") or rec.get("TargetIDAbsolutePath") or rec.get("NetworkPath") or ""
            yield self.row(evidence_id=evidence_id, host=host, artifact="lnk", csv_rel=csv_rel, line=line,
                           rec=rec, ts=None, ts_from=("SourceModified", "SourceCreated"),
                           user=image_user(src, extract_dir), object_path=target or None,
                           message=(f"lnk: {_base_name(src)} -> {target} "
                                    f"created={rec.get('SourceCreated') or ''} "
                                    f"modified={rec.get('SourceModified') or ''}"))


@register
class EzJLECmd(EzStep):
    """JLECmd once over the whole extraction: ``jlecmd_AutomaticDestinations.csv`` (one row per
    DestList entry, artifact ``jumplist.auto``) and ``jlecmd_CustomDestinations.csv``
    (``jumplist.custom``). Dissect has no jump list plugin: without JLECmd they are not parsed."""

    name = "ez_jlecmd"
    tool = "JLECmd"
    whole_extract = True

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        artifact = "jumplist.custom" if "customdestinations" in csv_path.name.lower() else "jumplist.auto"
        extract_dir = self.__dict__.get("_extract_dir")
        for line, rec in self.read_csv(csv_path):
            # a custom jump list has no Path column: the target's local path
            path = rec.get("Path") or rec.get("LocalPath") or rec.get("TargetIDAbsolutePath") or ""
            app = rec.get("AppIdDescription") or ""
            yield self.row(evidence_id=evidence_id, host=host, artifact=artifact, csv_rel=csv_rel, line=line,
                           rec=rec, ts=None, ts_from=("LastModified", "SourceModified"), process=app or None,
                           user=image_user(rec.get("SourceFile"), extract_dir), object_path=path or None,
                           message=f"jumplist: {app} opened {path}")


@register
class EzSBECmd(EzStep):
    """SBECmd once over the whole extraction (it finds the NTUSER.DAT / UsrClass.dat hives
    itself): one CSV per hive, every one mapped, artifact ``shellbags``."""

    name = "ez_sbecmd"
    tool = "SBECmd"
    whole_extract = True

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        for line, rec in self.read_csv(csv_path):
            path = rec.get("AbsolutePath") or ""
            yield self.row(evidence_id=evidence_id, host=host, artifact="shellbags", csv_rel=csv_rel, line=line,
                           rec=rec, ts=None, ts_from=("LastInteracted", "LastWriteTime", "FirstInteracted"),
                           object_path=path or None,
                           message=f"shellbags: {path} last_interacted={rec.get('LastInteracted') or ''}")


@register
class EzRBCmd(EzStep):
    """RBCmd once per drive on its ``$Recycle.Bin`` (it recurses into the SID folders):
    ``<drive>/rbcmd.csv``, one row per ``$I`` file, artifact ``recyclebin``."""

    name = "ez_rbcmd"
    tool = "RBCmd"

    def invocations(self, exe: Path, inputs: list[Path], out_dir: Path, ctx: StepContext) -> list[Invocation]:
        entry = self._entry(ctx.settings)
        base = Path(ctx.extract_dir)
        bins: dict[str, tuple[Path, list[Path]]] = {}
        for p in inputs:
            try:
                parts = p.relative_to(base).parts
            except ValueError:
                continue
            if len(parts) >= 3:  # <drive>/$Recycle.Bin/<SID>/$I...
                bins.setdefault(parts[0], (base / parts[0] / parts[1], []))[1].append(p)
        out: list[Invocation] = []
        for drive in sorted(bins):
            folder, files = bins[drive]
            csv_dir = out_dir / drive
            argv = fill_args(entry.run.args, exe=exe, out_dir=csv_dir, name=self.csv_name, input_dir=folder)
            out.append(Invocation(self.extra_args(argv, ctx=ctx, exe=exe), csv_dir, _rel(folder, base), files))
        return out

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        for line, rec in self.read_csv(csv_path):
            name = rec.get("FileName") or ""
            row = self.row(evidence_id=evidence_id, host=host, artifact="recyclebin", csv_rel=csv_rel, line=line,
                           rec=rec, ts=parse_ts(rec.get("DeletedOn")), object_path=name or None,
                           message=(f"recyclebin: {name} deleted={rec.get('DeletedOn') or ''} "
                                    f"size={rec.get('FileSize') or ''}"))
            m = _SID.search(rec.get("SourceName") or "")
            if m:  # the SID folder the $I file was in: the user who deleted it
                row["extra"]["sid"] = m.group(1)
            yield row


@register
class EzSrumECmd(EzStep):
    """SrumECmd on each drive's ``SRUDB.dat`` (with ``-r`` the drive's SOFTWARE hive when it was
    extracted): one CSV per SRUM table (``<stamp>_SrumECmd_<Kind>_Output.csv``), artifact
    ``sru.<kind in snake case>``.

    A dirty database SrumECmd cannot open: the sru folder is copied to ``<work>/sru_copy``,
    ``esentutl /r sru /i`` replays its logs there and SrumECmd runs once more on the copy.
    ``02_extracted`` is never changed. When that fails too, a limitation note (and the Dissect
    fallback)."""

    name = "ez_srumecmd"
    tool = "SrumECmd"

    def extra_args(self, argv: list[str], *, ctx: StepContext, exe: Path) -> list[str]:
        argv = _with_temp(argv, ctx, self.tool)
        try:
            srudb = Path(argv[argv.index("-f") + 1])
            drive = srudb.relative_to(Path(os.path.abspath(ctx.extract_dir))).parts[0]
        except (ValueError, IndexError, TypeError):
            return argv
        software = Path(os.path.abspath(ctx.extract_dir)) / drive / "Windows" / "System32" / "config" / "SOFTWARE"
        if not software.is_file():
            return argv  # -r is optional: without it SrumECmd leaves the app names unresolved
        return insert_after(argv, "-f", ["-r", str(software)])

    def on_no_records(self, inv: Invocation, output: str, ctx: StepContext, *, log: Path, retried: bool,
                      timeout_s: float) -> tuple[Invocation | None, list[str], bool]:
        if not _DIRTY.search(output) or not inv.inputs:
            return None, [], False
        copy = ctx.work_dir / "sru_copy"
        where = _rel(copy, ctx.case_dir)
        lead = f"SrumECmd: {_rel(inv.inputs[0], ctx.extract_dir)}"
        if retried:
            return None, [f"{lead} is still dirty after esentutl /r sru /i on a copy ({where}); "
                          f"SRUDB.dat not parsed by SrumECmd (limitation)"], True
        src = inv.inputs[0]
        try:
            if copy.exists():
                shutil.rmtree(copy, onexc=_force_remove)
            copy.mkdir(parents=True)
            for p in src.parent.iterdir():
                if p.is_file():
                    shutil.copyfile(p, copy / p.name)  # contents only: the copy is writable
        except OSError as e:
            return None, [f"{lead} is dirty; copying its folder to {where} failed ({e}): not repaired, "
                          f"SRUDB.dat not parsed by SrumECmd (limitation)"], True
        res = ESENTUTL(copy, log, min(timeout_s, _ESENTUTL_TIMEOUT_S))
        if res.error is not None or res.timed_out or res.returncode != 0:
            code = res.returncode
            if code is not None and code >= 1 << 31:  # a negative JET error as an unsigned exit code
                code -= 1 << 32
            why = (f"could not start ({res.error})" if res.error is not None
                   else "timed out" if res.timed_out else f"exited {code}")
            return None, [f"{lead} is dirty; esentutl /r sru /i {why} on its copy in {where}: not repaired, "
                          f"SRUDB.dat not parsed by SrumECmd (limitation)"], True
        argv = set_flag(inv.argv, "-f", os.path.abspath(copy / src.name))
        return (Invocation(argv, inv.csv_dir, f"{inv.label} (repaired copy)", list(inv.inputs)),
                [f"{lead} is dirty; esentutl /r sru /i replayed its transaction logs into a copy in {where} "
                 f"(02_extracted unchanged) and SrumECmd parsed the copy"], False)

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        m = _SRUM_CSV.match(csv_path.stem)
        kind = _snake(m.group(1) if m else csv_path.stem) or "other"
        artifact = f"sru.{kind}"
        counters = _SRU_COUNTERS.get(kind, ())
        for line, rec in self.read_csv(csv_path):
            exe = rec.get("ExeInfo") or ""
            shown = " ".join(f"{c}={rec[c]}" for c in counters if rec.get(c))
            yield self.row(evidence_id=evidence_id, host=host, artifact=artifact, csv_rel=csv_rel, line=line,
                           rec=rec, ts=parse_ts(rec.get("Timestamp")), process=exe or None,
                           user=rec.get("UserName") or rec.get("Sid") or None,
                           message=f"{artifact}: {exe}" + (f" {shown}" if shown else ""))


@register
class EzSQLECmd(EzStep):
    """SQLECmd once over the whole extraction with ``--hunt`` (every SQLite file is tried against
    every map): one CSV per map query (``<stamp>_<CSVPrefix>_<BaseFileName>[_<map id>].csv``),
    artifact ``browser.<map>`` for Chrome/Chromium, Edge and Firefox maps, else ``sqlite.<map>``."""

    name = "ez_sqlecmd"
    tool = "SQLECmd"
    whole_extract = True

    def extra_args(self, argv: list[str], *, ctx: StepContext, exe: Path) -> list[str]:
        argv = argv if "--hunt" in argv else insert_after(argv, "-d", ["--hunt"])
        return _with_temp(argv, ctx, self.tool)

    def run(self, item, ctx: StepContext):
        self.__dict__["_settings"] = ctx.settings  # map_csv: is the Windows Timeline WxTCmd's?
        return super().run(item, ctx)

    @staticmethod
    def _is_timeline(csv_path: Path) -> bool:
        """A CSV of SQLECmd's ActivitiesCache map (``Windows_ActivitiesCache.smap``)."""
        return bool(_SQL_TIMELINE.search(csv_path.stem))

    def _timeline_by_wxtcmd(self) -> bool:
        """WxTCmd's step parses the Windows Timeline (engine ez and the step exists): SQLECmd's
        ActivitiesCache rows would duplicate its rows."""
        return (engine_for("windows_timeline", self.__dict__.get("_settings")) == "ez"
                and dw._ez_step_registered("ez_wxtcmd"))

    def after_invocation(self, inv: Invocation, records: dict[str, int]) -> list[str]:
        kept = sum(n for name, n in records.items() if self._is_timeline(Path(name)))
        if kept and self._timeline_by_wxtcmd():
            return [f"ActivitiesCache parsed by ez_wxtcmd: SQLECmd's ActivitiesCache map output "
                    f"({kept} record(s)) is kept raw, not loaded as rows"]
        return []

    @staticmethod
    def _artifact(csv_path: Path) -> str:
        stem = _SQL_MAP_ID.sub("", re.sub(r"^\d{14}_", "", csv_path.stem))
        slug = _snake(stem) or "other"
        prefix = stem.split("_", 1)[0]
        return f"browser.{slug}" if _SQL_BROWSER.search(prefix) else f"sqlite.{slug}"

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        if self._is_timeline(csv_path) and self._timeline_by_wxtcmd():
            for _ in self.read_csv(csv_path):  # counted for the output record, kept raw
                pass
            return
        artifact = self._artifact(csv_path)
        extract_dir = self.__dict__.get("_extract_dir")
        ts_cols: tuple[str, ...] | None = None
        for line, rec in self.read_csv(csv_path):
            if ts_cols is None:  # the columns are the same for every record of a CSV
                ts_cols = tuple(c for c in rec if _SQL_TS.search(c))
            url = rec.get("URL") or rec.get("Url") or ""
            obj = url or image_path(rec.get("SourceFile"), extract_dir) or ""
            title = rec.get("Title") or rec.get("URLTitle") or ""
            yield self.row(evidence_id=evidence_id, host=host, artifact=artifact, csv_rel=csv_rel, line=line,
                           rec=rec, ts=None, ts_from=ts_cols, object_path=obj or None,
                           message=f"{artifact}: {title or obj}")


@register
class EzWxTCmd(EzStep):
    """WxTCmd once per ActivitiesCache.db (CSVs in ``<raw>/<n>``): ``*_Activity.csv`` (artifact
    ``windows_timeline.activity``), ``*_ActivityOperations.csv`` (``windows_timeline.operation``) and
    ``*_Activity_PackageIDs.csv`` (``windows_timeline.package``). The user is the profile WxTCmd
    puts in the CSV name."""

    name = "ez_wxtcmd"
    tool = "WxTCmd"

    def extra_args(self, argv: list[str], *, ctx: StepContext, exe: Path) -> list[str]:
        return _with_temp(argv, ctx, self.tool)

    def invocations(self, exe: Path, inputs: list[Path], out_dir: Path, ctx: StepContext) -> list[Invocation]:
        entry = self._entry(ctx.settings)
        base = Path(ctx.extract_dir)
        out: list[Invocation] = []
        for n, db in enumerate(inputs, 1):
            csv_dir = out_dir / str(n)
            argv = fill_args(entry.run.args, exe=exe, out_dir=csv_dir, name=self.csv_name, input=db)
            out.append(Invocation(self.extra_args(argv, ctx=ctx, exe=exe), csv_dir, _rel(db, base), [db]))
        return out

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        m = _WXT_CSV.match(csv_path.stem)
        kind = (m.group("kind") if m else "").lower()
        user = (m.group("user") if m else None) or None
        package = kind.startswith("activitypackageid") or kind == "activity_packageids"
        artifact = ("windows_timeline.package" if package else
                    "windows_timeline.operation" if kind == "activityoperations" else "windows_timeline.activity")
        for line, rec in self.read_csv(csv_path):
            rec = dict(rec)
            for col in _WXT_LONG:
                if col in rec:
                    rec[col] = _truncate(rec[col])
            if package:
                name = rec.get("Name") or ""
                yield self.row(evidence_id=evidence_id, host=host, artifact=artifact, csv_rel=csv_rel, line=line,
                               rec=rec, ts=parse_ts(rec.get("Expires")), user=user,
                               message=(f"{artifact}: {name} platform={rec.get('Platform') or ''} "
                                        f"expires={rec.get('Expires') or ''}"))
                continue
            exe = rec.get("Executable") or ""
            text = rec.get("DisplayText") or ""
            yield self.row(evidence_id=evidence_id, host=host, artifact=artifact, csv_rel=csv_rel, line=line,
                           rec=rec, ts=parse_ts(rec.get("StartTime")), process=exe or None, user=user,
                           object_path=text or rec.get("ContentInfo") or None,
                           message=(f"windows_timeline: {exe} {text} start={rec.get('StartTime') or ''} "
                                    f"end={rec.get('EndTime') or ''}"))


@register
class EzRecentFileCacheParser(EzStep):
    """RecentFileCacheParser on each drive's ``RecentFileCache.bcf`` (Windows 7): one row per
    program path, artifact ``recentfilecache`` (the file records no time per entry)."""

    name = "ez_recentfilecacheparser"
    tool = "RecentFileCacheParser"
    csv_name = "recentfilecache"

    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]:
        for line, rec in self.read_csv(csv_path):
            path = rec.get("Filename") or rec.get("FileName") or ""
            yield self.row(evidence_id=evidence_id, host=host, artifact="recentfilecache", csv_rel=csv_rel,
                           line=line, rec=rec, ts=None, object_path=path or None,
                           message=f"recentfilecache: {path}")

