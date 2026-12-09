"""EvtxECmd, MFTECmd, AmcacheParser, AppCompatCacheParser and RECmd steps, run against the fake EZ
tool (.cmd launcher -> tests/eztools/fake_ez.py) and the synthetic CSVs of tests/fixtures/ez/<Tool>/.
Every path lives under ``tmp_path / "case dir"`` (spaces)."""
from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # tests/: eztools.*, toolreg.fakes

from eztools.steps_env import FIXTURES, env  # noqa: E402,F401  (env: the pytest fixture)
from eztools.steps_env import FakeTarget as _FakeTarget
from eztools.steps_env import _Rec  # noqa: E402
from eztools.steps_env import argvs as _argvs  # noqa: E402
from eztools.steps_env import header as _header  # noqa: E402
from eztools.steps_env import invocations as _invocations  # noqa: E402
from eztools.steps_env import map_rows as _map  # noqa: E402
from eztools.steps_env import outputs as _outputs  # noqa: E402
from eztools.steps_env import rows_of as _rows  # noqa: E402
from eztools.steps_env import write_csv as _write_csv  # noqa: E402

from dfir.eztools.catalog import cli_tools  # noqa: E402
from dfir.parsers import dissect_windows as dw  # noqa: E402
from dfir.parsers.ez_tools_a import (EzAmcacheParser, EzAppCompatCacheParser, EzEvtxECmd,  # noqa: E402
                                     EzMFTECmd, EzRECmd)
from dfir.pipeline.base import get_parser  # noqa: E402
from dfir.pipeline.playbooks import load_playbook  # noqa: E402
from dfir.settings import Settings  # noqa: E402
from dfir.toolreg import status as tstatus  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="EZ tools are Windows tools")

LOGS = "C/Windows/System32/winevt/Logs"
CONFIG = "C/Windows/System32/config"


def test_steps_registered():
    for cls, name, tool in [(EzEvtxECmd, "ez_evtxecmd", "EvtxECmd"), (EzMFTECmd, "ez_mftecmd", "MFTECmd"),
                            (EzAmcacheParser, "ez_amcacheparser", "AmcacheParser"),
                            (EzAppCompatCacheParser, "ez_appcompatcacheparser", "AppCompatCacheParser"),
                            (EzRECmd, "ez_recmd", "RECmd")]:
        assert isinstance(get_parser(name), cls)
        assert (cls.name, cls.tool) == (name, tool)


# ---- EvtxECmd ---------------------------------------------------------------------------------

def test_evtxecmd_argv(env):
    item, ctx, cmd = env("EvtxECmd", {f"{LOGS}/Security.evtx": b"ElfFile synthetic",
                                      f"{LOGS}/System.evtx": b"ElfFile synthetic"})
    invs, raw = _invocations(EzEvtxECmd(), ctx)
    logs = ctx.extract_dir / LOGS
    assert [i.argv for i in invs] == [[str(cmd), "-d", str(logs), "--csv", str(raw / "C"),
                                       "--csvf", "evtxecmd.csv"]]
    # a Logs folder with no .evtx is no input
    for p in (ctx.extract_dir / LOGS).iterdir():
        p.unlink()
    (ctx.extract_dir / LOGS / "readme.txt").write_text("x", encoding="utf-8")
    assert EzEvtxECmd().inputs(ctx, EzEvtxECmd._roots(ctx)) == []


def test_evtxecmd_maps_rows(env):
    item, ctx, _cmd = env("EvtxECmd", {})
    src = str(ctx.extract_dir / LOGS / "Security.evtx")
    payload = "{" + "p" * 9000 + "}"
    csv_path = _write_csv(ctx.work_dir / "evtxecmd.csv", _header("EvtxECmd", "evtxecmd.csv"), [
        {"RecordNumber": "1", "EventRecordId": "7", "TimeCreated": "2026-02-01 10:00:00.1234567",
         "EventId": "4688", "Channel": "Security", "Computer": "WKS02.example.test",
         "MapDescription": "A new process has been created", "UserName": "EXAMPLE\\bob",
         "PayloadData1": "Parent: C:\\Windows\\explorer.exe", "PayloadData3": "",
         "PayloadData6": "Elevation: full", "ExecutableInfo": "C:\\Temp\\run.exe", "SourceFile": src,
         "Payload": payload, "HiddenRecord": "False"},
        {"EventId": "1", "Channel": "Setup", "TimeCreated": "2026-02-02 00:00:00.0000000"}])
    a, b = _map(EzEvtxECmd(), ctx, csv_path, "rel/evtxecmd.csv")
    assert a["artifact"] == "evtx" and a["event_type"] == "Security:4688"
    assert a["ts_utc"] == "2026-02-01T10:00:00.123456+00:00"
    assert (a["host"], a["user"], a["process"]) == ("WKS02.example.test", "EXAMPLE\\bob", "C:\\Temp\\run.exe")
    assert a["object_path"] == "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"
    assert a["extra"]["SourceFile"] == src  # the raw value is kept
    assert a["message"] == ("Security 4688: A new process has been created | Parent: C:\\Windows\\explorer.exe"
                            " | Elevation: full")
    assert a["extra"]["Payload"] == payload[:8000] + "…[truncated]"
    assert a["extra"]["HiddenRecord"] == "False" and "PayloadData3" not in a["extra"]
    assert a["raw_ref"] == "E001:ez:EvtxECmd:rel/evtxecmd.csv#L2"
    assert b["message"] == "Setup 1:" and b["host"] == "HOST1" and b["user"] is None


def test_evtxecmd_end_to_end_fake(env):
    item, ctx, cmd = env("EvtxECmd", {f"{LOGS}/Security.evtx": b"ElfFile synthetic"})
    out = EzEvtxECmd().run(item, ctx)
    assert out.status == "done", out.notes
    raw = ctx.parsed_dir / "ez" / "EvtxECmd"
    assert _argvs(env) == [["-d", str(ctx.extract_dir / LOGS), "--csv", str(raw / "C"),
                            "--csvf", "evtxecmd.csv"]]
    rows = _rows(out)
    assert [r["event_type"] for r in rows] == ["Security:4624", "System:7045", "Application:1000"]
    assert rows[0]["message"] == "Security 4624: Successful logon | LogonType 3 | LogonId: 0x1234"
    assert rows[1]["message"] == ("System 7045: A service was installed in the system | Name: SyntheticSvc"
                                  " | StartType: demand start | ImagePath: C:\\Temp\\svc.exe")
    assert rows[2]["message"] == "Application 1000:"
    assert rows[0]["user"] == "EXAMPLE\\alice" and rows[1]["user"] is None
    assert {r["host"] for r in rows} == {"WKS01.example.test"}
    assert _outputs(out)["evtxecmd.csv"].rows == 3 and out.artifacts["engine"] == "ez"


def test_evtxecmd_unavailable_falls_back_to_dissect_evtx(env):
    item, ctx, _cmd = env("EvtxECmd", {f"{LOGS}/Security.evtx": b"x"}, installed=False)
    out = EzEvtxECmd().run(item, ctx)
    assert out.notes[0].endswith("; parsed with Dissect plugins evtx instead")
    assert [r["artifact"] for r in _rows(out)] == ["evtx"]


def test_evtxecmd_error_processing_with_exit_0_falls_back(env):
    # "Error processing <file>. Message: ..." with exit 0 and no CSV is a failure: Dissect parses the logs
    item, ctx, _cmd = env("EvtxECmd", {f"{LOGS}/Security.evtx": b"ElfFile synthetic"}, mode="errproc0")
    out = EzEvtxECmd().run(item, ctx)
    assert out.status == "partial", out.notes
    assert out.artifacts["engine"] == "dissect-fallback"
    assert any(n.startswith("EvtxECmd reported an error on C/Windows/System32/winevt/Logs and wrote no CSV")
               for n in out.notes), out.notes
    assert "EvtxECmd failed with no rows; parsed with Dissect plugins evtx instead" in out.notes
    assert [r["artifact"] for r in _rows(out)] == ["evtx"]


# ---- MFTECmd ----------------------------------------------------------------------------------

_NTFS = {"C/$MFT": b"FILE0 synthetic", "C/$Extend/$J": b"\0" * 16, "D/$Extend/$J": b"\0" * 16}


def test_mftecmd_argv(env):
    item, ctx, cmd = env("MFTECmd", _NTFS)
    invs, raw = _invocations(EzMFTECmd(), ctx)
    ex = ctx.extract_dir
    assert [i.argv for i in invs] == [
        [str(cmd), "-f", str(ex / "C" / "$MFT"), "--csv", str(raw / "C" / "mft"), "--csvf", "mft.csv"],
        [str(cmd), "-f", str(ex / "C" / "$Extend" / "$J"), "-m", str(ex / "C" / "$MFT"), "--mno",
         "--csv", str(raw / "C" / "usn"), "--csvf", "usnjrnl.csv"],
        # no $MFT on D: no -m
        [str(cmd), "-f", str(ex / "D" / "$Extend" / "$J"), "--csv", str(raw / "D" / "usn"),
         "--csvf", "usnjrnl.csv"]]
    assert [i.label for i in invs] == ["C/$MFT", "C/$Extend/$J", "D/$Extend/$J"]


def test_mftecmd_maps_rows(env):
    item, ctx, _cmd = env("MFTECmd", {})
    step = EzMFTECmd()
    raw = ctx.parsed_dir / "ez" / "MFTECmd"
    mft = raw / "C" / "mft" / "mft.csv"
    mft.parent.mkdir(parents=True)
    mft.write_bytes((FIXTURES / "MFTECmd" / "mft.csv").read_bytes())
    root, tool, gone = _map(step, ctx, mft)
    assert root["artifact"] == "mft" and root["object_path"] == "C:\\$MFT"
    assert tool["object_path"] == "C:\\Users\\alice\\Downloads\\tool.exe"
    assert tool["ts_utc"] == "2026-01-12T14:05:06.765432+00:00"
    assert tool["message"] == ("mft: C:\\Users\\alice\\Downloads\\tool.exe created=2026-01-12 14:05:06.7654321 "
                               "modified=2026-01-12 14:05:07.0000000 size=73802 in_use=True")
    assert tool["extra"]["ParentPath"] == ".\\Users\\alice\\Downloads"
    assert tool["extra"]["ZoneIdContents"] == "[ZoneTransfer]\nZoneId=3"
    assert gone["ts_utc"] == "2026-01-13T09:00:00+00:00"  # no Created0x10: LastModified0x10
    assert gone["extra"]["ts_column"] == "LastModified0x10" and "ts_column" not in tool["extra"]
    assert gone["message"].endswith("created= modified=2026-01-13 09:00:00.0000000 size=12 in_use=False")
    usn = raw / "C" / "usn" / "usnjrnl.csv"
    usn.parent.mkdir(parents=True)
    usn.write_bytes((FIXTURES / "MFTECmd" / "usnjrnl.csv").read_bytes())
    a, b = _map(step, ctx, usn)
    assert a["artifact"] == "usnjrnl" and a["ts_utc"] == "2026-01-12T14:05:06.765432+00:00"
    assert a["object_path"] == "C:\\Users\\alice\\Downloads\\tool.exe" and a["action"] == "FileCreate"
    assert b["message"] == "usnjrnl: tool.exe DataExtend|FileCreate|Close"
    # a $J parsed without $MFT has no parent path: the name alone
    no_parent = _write_csv(raw / "D" / "usn" / "usnjrnl.csv", _header("MFTECmd", "usnjrnl.csv"),
                           [{"Name": "x.tmp", "UpdateTimestamp": "2026-01-01 00:00:00.0000000",
                             "UpdateReasons": "FileDelete|Close"}])
    (r,) = _map(step, ctx, no_parent)
    assert r["object_path"] == "x.tmp" and r["action"] == "FileDelete|Close"


def test_mftecmd_end_to_end_fake(env):
    item, ctx, _cmd = env("MFTECmd", {"C/$MFT": b"FILE0 synthetic", "C/$Extend/$J": b"\0" * 16})
    out = EzMFTECmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert [a[a.index("--csvf") + 1] for a in _argvs(env)] == ["mft.csv", "usnjrnl.csv"]
    rows = _rows(out)
    assert [r["artifact"] for r in rows] == ["mft"] * 3 + ["usnjrnl"] * 2
    outs = _outputs(out)
    assert (outs["mft.csv"].rows, outs["usnjrnl.csv"].rows) == (3, 2)
    assert "2 MFTECmd invocations; the command shown is the first" in out.notes


@pytest.mark.parametrize("engine,expected", [({"mft": "dissect"}, ["usnjrnl.csv"]),
                                             ({"usnjrnl": "dissect"}, ["mft.csv"]),
                                             ({"usnjrnl": "both"}, ["mft.csv", "usnjrnl.csv"])])
def test_mftecmd_runs_only_wanted_keys(env, engine, expected):
    item, ctx, _cmd = env("MFTECmd", {"C/$MFT": b"FILE0 synthetic", "C/$Extend/$J": b"\0" * 16},
                          engine=engine)
    out = EzMFTECmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert [a[a.index("--csvf") + 1] for a in _argvs(env)] == expected
    names = {"mft.csv": "mft", "usnjrnl.csv": "usnjrnl"}
    assert {r["artifact"] for r in _rows(out)} == {names[e] for e in expected}


def test_mftecmd_no_wanted_key_skips(env):
    item, ctx, _cmd = env("MFTECmd", _NTFS, engine={"mft": "dissect", "usnjrnl": "dissect"})
    out = EzMFTECmd().run(item, ctx)
    assert out.status == "done" and out.rows_file is None and _argvs(env) == []


@pytest.mark.parametrize("files,ran,gap", [({"C/$MFT": b"FILE0 synthetic"}, "mft.csv", "usnjrnl"),
                                           ({"C/$Extend/$J": b"\0" * 16}, "usnjrnl.csv", "mft")])
def test_mftecmd_one_file_kind_runs_dissect_for_the_other_key(env, monkeypatch, files, ran, gap):
    class _Kw(_FakeTarget):
        def get_function(self, name):
            return object(), lambda **kw: iter([_Rec({"ts": datetime(2024, 1, 1), "name": name})])

    monkeypatch.setattr(dw, "Target", _Kw)
    item, ctx, _cmd = env("MFTECmd", files)
    out = EzMFTECmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert [a[a.index("--csvf") + 1] for a in _argvs(env)] == [ran]
    assert any(n.startswith(f"MFTECmd had no input for {gap}; parsed with Dissect plugins") for n in out.notes)
    assert len(_FakeTarget.opened) == 1
    assert _rows(out)[-1]["ts_utc"].startswith("2024-01-01")  # the fallback's row follows the tool's


def test_mftecmd_one_file_kind_and_empty_fallback_is_partial(env, monkeypatch):
    class _Empty(_FakeTarget):
        def get_function(self, name):
            return object(), lambda: iter([])

    monkeypatch.setattr(dw, "Target", _Empty)
    item, ctx, _cmd = env("MFTECmd", {"C/$MFT": b"FILE0 synthetic"})
    out = EzMFTECmd().run(item, ctx)
    assert out.status == "partial", out.notes
    assert any("found no usnjrnl records either" in n for n in out.notes)
    assert {r["artifact"] for r in _rows(out)} == {"mft"}


# ---- AmcacheParser ----------------------------------------------------------------------------

_AMCACHE = {"C/Windows/AppCompat/Programs/Amcache.hve": b"regf synthetic"}


def test_amcacheparser_argv(env):
    item, ctx, cmd = env("AmcacheParser", _AMCACHE)
    invs, raw = _invocations(EzAmcacheParser(), ctx)
    hve = ctx.extract_dir / "C" / "Windows" / "AppCompat" / "Programs" / "Amcache.hve"
    assert [i.argv for i in invs] == [[str(cmd), "-f", str(hve), "--csv", str(raw / "C"),
                                       "--csvf", "amcache.csv", "-i"]]


def test_amcacheparser_maps_rows(env):
    item, ctx, _cmd = env("AmcacheParser", {})
    step = EzAmcacheParser()
    d = ctx.work_dir / "raw"
    d.mkdir()
    for f in (FIXTURES / "AmcacheParser").glob("*.csv"):
        (d / f.name).write_bytes(f.read_bytes())
    a, b = _map(step, ctx, d / "amcache_UnassociatedFileEntries.csv")
    assert a["artifact"] == "amcache.unassociated_file_entries"
    assert a["ts_utc"] == "2026-01-12T14:06:00+00:00"  # FileKeyLastWriteTimestamp
    assert (a["object_path"], a["process"]) == ("c:\\users\\alice\\downloads\\tool.exe", "tool.exe")
    assert a["message"] == ("amcache.unassociated_file_entries: c:\\users\\alice\\downloads\\tool.exe "
                            "sha1=" + "a" * 40)
    assert "ts_column" not in a["extra"]  # the first-choice column
    assert b["ts_utc"] == "2025-11-02T08:30:00+00:00"  # no FileKeyLastWriteTimestamp: LinkDate
    assert b["extra"]["ts_column"] == "LinkDate"
    (p,) = _map(step, ctx, d / "amcache_ProgramEntries.csv")
    assert p["artifact"] == "amcache.program_entries" and p["ts_utc"] == "2026-01-05T12:00:00+00:00"
    assert "ts_column" not in p["extra"]  # this CSV has no FileKeyLastWriteTimestamp column
    assert p["object_path"] is None and p["process"] == "Synthetic Suite"
    assert p["message"] == "amcache.program_entries: Synthetic Suite sha1="
    assert p["extra"]["UninstallString"] == '"C:\\Program Files\\Synthetic Suite\\uninstall.exe"'
    (s,) = _map(step, ctx, d / "amcache_ShortCuts.csv")
    assert s["artifact"] == "amcache.short_cuts" and s["ts_utc"] == "2026-01-05T12:00:01+00:00"
    old = _write_csv(d / "amcache_OldFormat_UnassociatedFileEntries.csv", ["FullPath", "SHA1"],
                     [{"FullPath": "c:\\old\\x.exe", "SHA1": "c" * 40}])
    (o,) = _map(step, ctx, old)
    assert o["artifact"] == "amcache.old_format_unassociated_file_entries" and o["ts_utc"] is None


def test_amcacheparser_end_to_end_fake(env):
    item, ctx, _cmd = env("AmcacheParser", _AMCACHE)
    out = EzAmcacheParser().run(item, ctx)
    assert out.status == "done", out.notes
    assert len(_argvs(env)) == 1
    rows = _rows(out)
    assert sorted({r["artifact"] for r in rows}) == ["amcache.program_entries", "amcache.short_cuts",
                                                     "amcache.unassociated_file_entries"]
    assert len(rows) == 4
    outs = _outputs(out)
    assert outs["amcache_UnassociatedFileEntries.csv"].rows == 2 and outs["amcache_ShortCuts.csv"].rows == 1


def test_amcacheparser_unavailable_falls_back(env):
    item, ctx, _cmd = env("AmcacheParser", _AMCACHE, installed=False)
    out = EzAmcacheParser().run(item, ctx)
    assert out.notes[0].endswith("; parsed with Dissect plugins amcache.applications, "
                                 "amcache.application_files instead")
    assert [r["artifact"] for r in _rows(out)] == ["amcache.applications", "amcache.application_files"]


# ---- AppCompatCacheParser ---------------------------------------------------------------------

_SYSTEM = {f"{CONFIG}/SYSTEM": b"regf synthetic", f"{CONFIG}/SYSTEM.LOG1": b"x", f"{CONFIG}/SYSTEM.LOG2": b"x"}


def test_appcompatcacheparser_argv(env):
    item, ctx, cmd = env("AppCompatCacheParser", _SYSTEM)
    invs, raw = _invocations(EzAppCompatCacheParser(), ctx)
    # no --nl: the tool replays the SYSTEM.LOG1/LOG2 transaction logs next to a dirty hive
    assert [i.argv for i in invs] == [[str(cmd), "-f", str(ctx.extract_dir / CONFIG / "SYSTEM"),
                                       "--csv", str(raw / "C"), "--csvf", "shimcache.csv"]]


def test_appcompatcacheparser_maps_rows(env):
    item, ctx, _cmd = env("AppCompatCacheParser", {})
    a, _b, c = _map(EzAppCompatCacheParser(), ctx, FIXTURES / "AppCompatCacheParser" / "shimcache.csv")
    assert a["artifact"] == "shimcache" and a["ts_utc"] == "2026-01-12T14:05:07+00:00"
    assert a["object_path"] == "C:\\Users\\alice\\Downloads\\tool.exe"
    assert a["message"] == "shimcache: C:\\Users\\alice\\Downloads\\tool.exe position=0 executed=Yes"
    assert c["extra"]["ControlSet"] == "2" and c["extra"]["Duplicate"] == "True"


def test_appcompatcacheparser_end_to_end_fake(env):
    item, ctx, _cmd = env("AppCompatCacheParser", _SYSTEM)
    out = EzAppCompatCacheParser().run(item, ctx)
    assert out.status == "done", out.notes
    assert len(_argvs(env)) == 1 and "--nl" not in _argvs(env)[0]
    rows = _rows(out)
    assert [r["artifact"] for r in rows] == ["shimcache"] * 3
    assert rows[1]["message"] == "shimcache: C:\\Windows\\System32\\notepad.exe position=1 executed=NA"


def test_appcompatcacheparser_error_with_exit_0_falls_back(env):
    # the real tool prints "There was an error" and exits 0 on a SYSTEM file that is not a hive
    item, ctx, _cmd = env("AppCompatCacheParser", _SYSTEM, mode="error0")
    out = EzAppCompatCacheParser().run(item, ctx)
    assert out.status == "partial", out.notes
    assert any(n.startswith("AppCompatCacheParser reported an error on C/Windows/System32/config/SYSTEM "
                            "and wrote no CSV; log tail: ") and "bad signature" in n for n in out.notes)
    assert "AppCompatCacheParser failed with no rows; parsed with Dissect plugins shimcache instead" in out.notes
    assert [r["artifact"] for r in _rows(out)] == ["shimcache"]
    assert not any(n.startswith("no data") for n in out.notes)


# ---- RECmd ------------------------------------------------------------------------------------

_HIVES = {f"{CONFIG}/SYSTEM": b"regf", f"{CONFIG}/SOFTWARE": b"regf", "C/Users/alice/NTUSER.DAT": b"regf"}


def test_recmd_argv(env):
    item, ctx, cmd = env("RECmd", _HIVES)
    invs, raw = _invocations(EzRECmd(), ctx)
    batches = cmd.parent / "BatchExamples"
    # one run over the whole extraction (RECmd finds the hives itself), the batch from settings
    assert [i.argv for i in invs] == [[str(cmd), "-d", str(ctx.extract_dir), "--bn",
                                       str(batches / "DFIRBatch.reb"), "--csv", str(raw),
                                       "--csvf", "recmd.csv"]]
    assert len(invs[0].inputs) == 3
    item, ctx, cmd = env("RECmd", _HIVES, batch="Kroll_Batch.reb", batches=("Kroll_Batch.reb",))
    (inv,), _raw = _invocations(EzRECmd(), ctx)
    assert inv.argv[inv.argv.index("--bn") + 1] == str(batches / "Kroll_Batch.reb")
    assert EzRECmd().extra_key(ctx.settings) == "Kroll_Batch.reb"


def test_recmd_maps_rows(env):
    item, ctx, _cmd = env("RECmd", {})
    ex = ctx.extract_dir
    header = _header("RECmd", "recmd.csv")
    csv_path = _write_csv(ctx.work_dir / "raw" / "recmd.csv", header, [
        {"HivePath": str(ex / "C" / "Users" / "alice" / "NTUSER.DAT"), "Description": "UserAssist",
         "Category": "Program Execution", "KeyPath": "ROOT\\Software\\Microsoft\\UserAssist\\Count",
         "ValueName": "tool.exe", "ValueData": "v" * 600, "LastWriteTimestamp": "2026-01-12 14:06:00.0000000"},
        {"HivePath": str(ex / "C" / "Windows" / "System32" / "config" / "SOFTWARE"), "Description": "Run key",
         "Category": "", "KeyPath": "ROOT\\Microsoft\\Windows\\CurrentVersion\\Run", "ValueName": "Updater",
         "ValueData": "C:\\x.exe", "LastWriteTimestamp": ""}])
    a, b = _map(EzRECmd(), ctx, csv_path, "rel/recmd.csv")
    assert a["artifact"] == "registry.program_execution" and a["ts_utc"] == "2026-01-12T14:06:00+00:00"
    assert a["object_path"] == "C:\\Users\\alice\\NTUSER.DAT\\ROOT\\Software\\Microsoft\\UserAssist\\Count"
    # the user comes from the path in the image (the case folder itself may be under C:\Users)
    assert a["user"] == "alice"
    assert a["message"] == ("registry: UserAssist ROOT\\Software\\Microsoft\\UserAssist\\Count tool.exe="
                            + "v" * 500)
    assert a["extra"]["ValueData"] == "v" * 600 and a["extra"]["HivePath"].endswith("NTUSER.DAT")
    assert b["artifact"] == "registry.other" and b["user"] is None and b["ts_utc"] is None
    assert b["object_path"] == "C:\\Windows\\System32\\config\\SOFTWARE\\ROOT\\Microsoft\\Windows\\CurrentVersion\\Run"
    assert b["message"] == "registry: Run key ROOT\\Microsoft\\Windows\\CurrentVersion\\Run Updater=C:\\x.exe"
    # a plugin's detail CSV (<csv>/<timestamp>/recmd_<Plugin>.csv) is kept raw: its values are in recmd.csv
    detail = _write_csv(ctx.work_dir / "raw" / "20260101000000" / "recmd_UserAssist.csv",
                        ["ProgramName", "RunCounter"], [{"ProgramName": "tool.exe", "RunCounter": "2"}])
    step = EzRECmd()
    assert _map(step, ctx, detail) == []
    assert step.__dict__["_readers"][str(detail)].rows == 1  # counted for the output record


def test_recmd_end_to_end_fake(env):
    item, ctx, cmd = env("RECmd", _HIVES)
    out = EzRECmd().run(item, ctx)
    assert out.status == "done", out.notes
    raw = ctx.parsed_dir / "ez" / "RECmd"
    assert _argvs(env) == [["-d", str(ctx.extract_dir), "--bn", str(cmd.parent / "BatchExamples" / "DFIRBatch.reb"),
                            "--csv", str(raw), "--csvf", "recmd.csv"]]
    rows = _rows(out)
    assert [r["artifact"] for r in rows] == ["registry.autoruns", "registry.program_execution", "registry.other"]
    assert _outputs(out)["recmd.csv"].rows == 3
    key = EzRECmd().resume_key(item, ctx.settings)
    assert key.endswith(":registry=ez:DFIRBatch.reb")


def test_recmd_missing_batch_falls_back_to_dissect(env):
    item, ctx, _cmd = env("RECmd", _HIVES, batch="Missing.reb")
    raw = ctx.parsed_dir / "ez" / "RECmd"
    stale = raw / "20250101000000" / "recmd_Old.csv"  # an earlier run's output
    stale.parent.mkdir(parents=True)
    stale.write_text("A\n1\n", encoding="utf-8")
    (raw / "recmd.csv").write_text("A\n1\n", encoding="utf-8")
    out = EzRECmd().run(item, ctx)
    assert out.status == "partial", out.notes
    assert out.notes[0].startswith("RECmd batch Missing.reb not found in BatchExamples")
    assert out.notes[0].endswith("; parsed with Dissect plugins runkeys, services, userassist, bam, "
                                       "mru.opensave, mru.lastvisited, mru.recentdocs, mru.run, mru.acmru, mru.mstsc, "
                                       "mru.networkdrive, mru.msoffice instead")
    assert _argvs(env) == [] and len(_FakeTarget.opened) == 1  # RECmd never ran; Dissect did
    assert [r["artifact"] for r in _rows(out)] == ["runkeys", "services", "userassist", "bam", "mru.opensave", "mru.lastvisited",
                                                "mru.recentdocs", "mru.run", "mru.acmru", "mru.mstsc", "mru.networkdrive", "mru.msoffice"]
    assert out.artifacts["engine"] == "dissect-fallback" and out.artifacts["missing_batch"] == "Missing.reb"
    assert not stale.exists() and not (raw / "recmd.csv").exists()  # the stale CSVs are gone


def test_recmd_missing_batch_and_no_fallback_rows_fails(env, monkeypatch):
    item, ctx, _cmd = env("RECmd", _HIVES, batch="Missing.reb")

    class _Empty(_FakeTarget):
        def get_function(self, name):
            return object(), lambda: iter([])

    monkeypatch.setattr(dw, "Target", _Empty)
    out = EzRECmd().run(item, ctx)
    assert out.status == "failed", out.notes
    assert out.notes[0].startswith("RECmd batch Missing.reb not found in BatchExamples")
    assert _rows(out) == [] and _argvs(env) == []


def test_recmd_missing_batch_only_matters_when_recmd_runs(env):
    # the batch only matters when RECmd runs: not installed -> the usual Dissect fallback
    item, ctx, _cmd = env("RECmd", _HIVES, batch="Missing.reb", installed=False)
    tstatus.clear_caches()
    ctx.settings.tools_dir = ctx.settings.tools_dir.parent / "nowhere"
    out = EzRECmd().run(item, ctx)
    assert out.artifacts["engine"] == "dissect-fallback"


def test_recmd_unavailable_falls_back_to_the_mru_plugins_too(env):
    item, ctx, _cmd = env("RECmd", _HIVES, installed=False)
    tstatus.clear_caches()
    ctx.settings.tools_dir = ctx.settings.tools_dir.parent / "nowhere"
    out = EzRECmd().run(item, ctx)
    assert out.artifacts["engine"] == "dissect-fallback"
    got = {r["artifact"] for r in _rows(out)}
    assert {"mru.opensave", "mru.lastvisited", "mru.recentdocs", "mru.run", "mru.acmru", "mru.mstsc",
            "mru.networkdrive", "mru.msoffice"} <= got


# ---- playbook and engine hand-over ------------------------------------------------------------

def test_playbook_has_one_step_per_cli_step_tool():
    pb = load_playbook("windows_disk")
    ez = {s.id: s for s in pb.steps if s.parser.startswith("ez_")}
    assert list(ez) == ["ez_pecmd", "ez_evtxecmd", "ez_mftecmd", "ez_amcacheparser",
                        "ez_appcompatcacheparser", "ez_recmd", "ez_lecmd", "ez_jlecmd", "ez_sbecmd",
                        "ez_rbcmd", "ez_srumecmd", "ez_sqlecmd", "ez_wxtcmd", "ez_recentfilecacheparser"]
    assert set(ez) == {t.step for t in cli_tools() if t.step}
    for sid, s in ez.items():
        assert s.parser == sid and s.needs == []
        assert get_parser(sid).name == sid
        assert s.after == (["dissect_evtx_extract"] if sid == "ez_evtxecmd" else ["extract_triage"])


def test_registered_steps_own_their_dissect_plugins():
    owned = dw.owned_plugins(["evtx", "amcache.applications", "shimcache", "runkeys", "services", "tasks"],
                             Settings(workers=1, tools={}))
    assert owned == {"evtx": "ez_evtxecmd", "amcache.applications": "ez_amcacheparser",
                     "shimcache": "ez_appcompatcacheparser", "runkeys": "ez_recmd", "services": "ez_recmd"}
