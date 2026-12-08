"""LECmd, JLECmd, SBECmd, RBCmd, SrumECmd, SQLECmd, WxTCmd and RecentFileCacheParser steps, run
against the fake EZ tool (.cmd launcher -> tests/eztools/fake_ez.py) and the synthetic CSVs of
tests/fixtures/ez/<Tool>/ (real column headers). Every path lives under ``tmp_path / "case dir"``."""
from __future__ import annotations

import hashlib
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # tests/: eztools.*, toolreg.fakes

from eztools.steps_env import FIXTURES, FakeTarget, argvs, env, header  # noqa: E402,F401
from eztools.steps_env import invocations, map_rows, outputs, rows_of, write_csv  # noqa: E402

from dfir.parsers import ez_tools_b  # noqa: E402
from dfir.parsers.ez_tools_b import (EzJLECmd, EzLECmd, EzRBCmd, EzRecentFileCacheParser,  # noqa: E402
                                     EzSBECmd, EzSQLECmd, EzSrumECmd, EzWxTCmd)
from dfir.pipeline.base import get_parser  # noqa: E402
from dfir.toolreg.proc import ToolRun  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="EZ tools are Windows tools")

RECENT = "C/Users/alice/AppData/Roaming/Microsoft/Windows/Recent"
SRU = "C/Windows/System32/sru"
SOFTWARE = "C/Windows/System32/config/SOFTWARE"


def test_steps_registered():
    for cls, name, tool in [(EzLECmd, "ez_lecmd", "LECmd"), (EzJLECmd, "ez_jlecmd", "JLECmd"),
                            (EzSBECmd, "ez_sbecmd", "SBECmd"), (EzRBCmd, "ez_rbcmd", "RBCmd"),
                            (EzSrumECmd, "ez_srumecmd", "SrumECmd"), (EzSQLECmd, "ez_sqlecmd", "SQLECmd"),
                            (EzWxTCmd, "ez_wxtcmd", "WxTCmd"),
                            (EzRecentFileCacheParser, "ez_recentfilecacheparser", "RecentFileCacheParser")]:
        assert isinstance(get_parser(name), cls)
        assert (cls.name, cls.tool) == (name, tool)


# ---- LECmd ------------------------------------------------------------------------------------

_LNK = {f"{RECENT}/report.docx.lnk": b"L\0\0\0 synthetic", "D/Users/bob/Desktop/x.lnk": b"L\0\0\0 synthetic"}


def test_lecmd_argv(env):
    item, ctx, cmd = env("LECmd", _LNK)
    invs, raw = invocations(EzLECmd(), ctx)
    # one run over the whole extraction (LECmd recurses into it)
    assert [i.argv for i in invs] == [[str(cmd), "-d", str(ctx.extract_dir), "--csv", str(raw),
                                       "--csvf", "lecmd.csv", "-q"]]
    assert len(invs[0].inputs) == 2 and invs[0].label == "02_extracted"
    item, ctx, cmd = env("LECmd", {})
    for p in ctx.extract_dir.rglob("*.lnk"):
        p.unlink()
    assert EzLECmd().inputs(ctx, EzLECmd._roots(ctx)) == []


def test_lecmd_maps_rows(env):
    item, ctx, _cmd = env("LECmd", {})
    src = str(ctx.extract_dir / "C" / "Users" / "alice" / "AppData" / "Roaming" / "Microsoft" / "Windows"
              / "Recent" / "report.docx.lnk")
    csv_path = write_csv(ctx.work_dir / "lecmd.csv", header("LECmd", "lecmd.csv"), [
        {"SourceFile": src, "SourceCreated": "2026-01-12 14:00:00", "SourceModified": "2026-01-12 14:07:00",
         "LocalPath": "C:\\Users\\alice\\Documents\\report.docx", "TargetIDAbsolutePath": "This PC\\x",
         "MachineID": "wks01"}])
    (a,) = map_rows(EzLECmd(), ctx, csv_path, "rel/lecmd.csv")
    assert a["artifact"] == "lnk" and a["ts_utc"] == "2026-01-12T14:07:00+00:00"
    assert a["object_path"] == "C:\\Users\\alice\\Documents\\report.docx"
    assert a["user"] == "alice"  # from SourceFile, as the path in the image
    assert a["message"] == ("lnk: report.docx.lnk -> C:\\Users\\alice\\Documents\\report.docx "
                            "created=2026-01-12 14:00:00 modified=2026-01-12 14:07:00")
    assert a["extra"]["SourceFile"] == src and "ts_column" not in a["extra"]
    assert a["raw_ref"] == "E001:ez:LECmd:rel/lecmd.csv#L2"
    first, second, third = map_rows(EzLECmd(), ctx, FIXTURES / "LECmd" / "lecmd.csv")
    assert first["object_path"] == "C:\\Users\\alice\\Documents\\report.docx"
    # SourceFile outside 02_extracted (the examiner's machine): no user from it
    assert first["user"] is None
    # no SourceModified: SourceCreated, recorded; no LocalPath: TargetIDAbsolutePath
    assert second["ts_utc"] == "2026-01-12T14:01:00+00:00" and second["extra"]["ts_column"] == "SourceCreated"
    assert second["object_path"] == "This PC\\Downloads"
    assert second["message"] == "lnk: Downloads.lnk -> This PC\\Downloads created=2026-01-12 14:01:00 modified="
    assert third["object_path"] == "\\\\FILESRV\\projects"  # NetworkPath last


def test_lecmd_end_to_end_fake(env):
    item, ctx, _cmd = env("LECmd", _LNK)
    out = EzLECmd().run(item, ctx)
    assert out.status == "done", out.notes
    raw = ctx.parsed_dir / "ez" / "LECmd"
    assert argvs(env) == [["-d", str(ctx.extract_dir), "--csv", str(raw), "--csvf", "lecmd.csv", "-q"]]
    rows = rows_of(out)
    assert [r["artifact"] for r in rows] == ["lnk"] * 3
    assert outputs(out)["lecmd.csv"].rows == 3 and out.artifacts["engine"] == "ez"


def test_lecmd_unavailable_falls_back_to_dissect_lnk(env):
    item, ctx, _cmd = env("LECmd", _LNK, installed=False)
    out = EzLECmd().run(item, ctx)
    assert out.notes[0].endswith("; parsed with Dissect plugins lnk instead")
    assert [r["artifact"] for r in rows_of(out)] == ["lnk"]


# ---- JLECmd -----------------------------------------------------------------------------------

_JL = {f"{RECENT}/AutomaticDestinations/9b9cdc69c1c24e2b.automaticDestinations-ms": b"synthetic",
       f"{RECENT}/CustomDestinations/5d696d521de238c3.customDestinations-ms": b"synthetic"}


def test_jlecmd_argv(env):
    item, ctx, cmd = env("JLECmd", _JL)
    invs, raw = invocations(EzJLECmd(), ctx)
    assert [i.argv for i in invs] == [[str(cmd), "-d", str(ctx.extract_dir), "--csv", str(raw),
                                       "--csvf", "jlecmd.csv", "-q"]]
    assert len(invs[0].inputs) == 2


def test_jlecmd_maps_rows(env):
    item, ctx, _cmd = env("JLECmd", {})
    d = ctx.work_dir / "raw"
    d.mkdir()
    for f in (FIXTURES / "JLECmd").glob("*.csv"):
        (d / f.name).write_bytes(f.read_bytes())
    a, b = map_rows(EzJLECmd(), ctx, d / "jlecmd_AutomaticDestinations.csv")
    assert a["artifact"] == "jumplist.auto" and a["ts_utc"] == "2026-01-12T14:07:30+00:00"
    assert (a["process"], a["object_path"]) == ("Notepad 64-bit", "C:\\Users\\alice\\Documents\\notes.txt")
    assert a["message"] == "jumplist: Notepad 64-bit opened C:\\Users\\alice\\Documents\\notes.txt"
    assert "ts_column" not in a["extra"] and a["extra"]["MRU"] == "0"
    # no LastModified: SourceModified (the jump list file's own time), recorded
    assert b["ts_utc"] == "2026-01-12T14:08:00+00:00" and b["extra"]["ts_column"] == "SourceModified"
    (c,) = map_rows(EzJLECmd(), ctx, d / "jlecmd_CustomDestinations.csv")
    # a custom jump list has no Path or LastModified column: LocalPath, SourceModified (not a fallback)
    assert c["artifact"] == "jumplist.custom" and c["ts_utc"] == "2026-01-12T15:00:00+00:00"
    assert c["object_path"] == "C:\\Program Files\\Synthetic\\browser.exe" and "ts_column" not in c["extra"]
    assert c["message"] == "jumplist: Synthetic Browser opened C:\\Program Files\\Synthetic\\browser.exe"
    # SourceFile in 02_extracted: the profile's user
    src = str(ctx.extract_dir / "C" / "Users" / "bob" / "AppData" / "x.automaticDestinations-ms")
    rec = write_csv(d / "x_AutomaticDestinations.csv", header("JLECmd", "jlecmd_AutomaticDestinations.csv"),
                    [{"SourceFile": src, "LastModified": "2026-01-01 00:00:00"}])
    (u,) = map_rows(EzJLECmd(), ctx, rec)
    assert u["user"] == "bob" and a["user"] is None


def test_jlecmd_end_to_end_fake(env):
    item, ctx, _cmd = env("JLECmd", _JL)
    out = EzJLECmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert argvs(env)[0][argvs(env)[0].index("--csvf") + 1] == "jlecmd.csv"
    assert [r["artifact"] for r in rows_of(out)] == ["jumplist.auto", "jumplist.auto", "jumplist.custom"]
    outs = outputs(out)
    assert (outs["jlecmd_AutomaticDestinations.csv"].rows, outs["jlecmd_CustomDestinations.csv"].rows) == (2, 1)


def test_jlecmd_without_tool_notes_limitation(env):
    item, ctx, _cmd = env("JLECmd", _JL, installed=False)
    out = EzJLECmd().run(item, ctx)
    assert out.status == "done" and rows_of(out) == []
    assert any(n.startswith("JLECmd unavailable") for n in out.notes)
    assert "JLECmd unavailable and Dissect has no jumplist plugin: jump lists not parsed" in out.notes
    assert FakeTarget.opened == [] and argvs(env) == []


def test_jlecmd_damaged_jump_list_is_a_failure_not_no_data(env):
    # the real JLECmd prints "Error processing <file>. Message: ..." and exits 0 without a CSV
    item, ctx, _cmd = env("JLECmd", _JL, mode="errproc0")
    out = EzJLECmd().run(item, ctx)
    assert out.status == "failed", out.notes
    assert any(n.startswith("JLECmd reported an error on 02_extracted and wrote no CSV; log tail: ")
               and "Empty custom destinations jump list" in n for n in out.notes), out.notes
    assert not any(n.startswith("no data") for n in out.notes)


def test_jlecmd_some_damaged_jump_lists_are_noted(env):
    item, ctx, _cmd = env("JLECmd", _JL, mode="errproc_partial")
    out = EzJLECmd().run(item, ctx)
    assert out.status == "done" and len(rows_of(out)) == 3
    (note,) = [n for n in out.notes if "error(s)" in n]
    assert note.startswith("JLECmd reported 1 error(s) on 02_extracted and parsed the rest; first: Error processing ")


# ---- SBECmd -----------------------------------------------------------------------------------

_HIVES = {"C/Users/alice/NTUSER.DAT": b"regf", "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat": b"regf"}


def test_sbecmd_argv(env):
    item, ctx, cmd = env("SBECmd", _HIVES)
    invs, raw = invocations(EzSBECmd(), ctx)
    assert [i.argv for i in invs] == [[str(cmd), "-d", str(ctx.extract_dir), "--csv", str(raw)]]


def test_sbecmd_maps_rows(env):
    item, ctx, _cmd = env("SBECmd", {})
    root, drive, stage, tools = map_rows(EzSBECmd(), ctx, FIXTURES / "SBECmd" / "alice_UsrClass.csv")
    assert {r["artifact"] for r in (root, drive, stage, tools)} == {"shellbags"}
    assert stage["ts_utc"] == "2026-01-12T14:08:00+00:00" and "ts_column" not in stage["extra"]
    assert stage["object_path"] == "This PC\\C:\\Temp\\stage"
    assert stage["message"] == "shellbags: This PC\\C:\\Temp\\stage last_interacted=2026-01-12 14:08:00"
    assert root["ts_utc"] == "2026-01-12T14:10:00+00:00" and root["extra"]["ts_column"] == "LastWriteTime"
    assert root["message"] == "shellbags: This PC last_interacted="
    assert tools["ts_utc"] == "2026-01-11T10:01:00+00:00" and tools["extra"]["ts_column"] == "FirstInteracted"


def test_sbecmd_end_to_end_fake(env):
    item, ctx, _cmd = env("SBECmd", _HIVES)
    out = EzSBECmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert argvs(env) == [["-d", str(ctx.extract_dir), "--csv", str(ctx.parsed_dir / "ez" / "SBECmd")]]
    assert [r["artifact"] for r in rows_of(out)] == ["shellbags"] * 4
    assert outputs(out)["alice_UsrClass.csv"].rows == 4


# ---- RBCmd ------------------------------------------------------------------------------------

_RB = {"C/$Recycle.Bin/S-1-5-21-1000-2000-3000-1001/$IABC123.txt": b"\x02synthetic",
       "C/$Recycle.Bin/S-1-5-21-1000-2000-3000-1002/$IDEF456.zip": b"\x02synthetic",
       "D/$Recycle.Bin/S-1-5-21-1000-2000-3000-1001/$IXYZ789.doc": b"\x02synthetic"}


def test_rbcmd_argv(env):
    item, ctx, cmd = env("RBCmd", _RB)
    invs, raw = invocations(EzRBCmd(), ctx)
    ex = ctx.extract_dir
    # one run per drive on its $Recycle.Bin (RBCmd recurses into the SID folders)
    assert [i.argv for i in invs] == [
        [str(cmd), "-d", str(ex / "C" / "$Recycle.Bin"), "--csv", str(raw / "C"), "--csvf", "rbcmd.csv", "-q"],
        [str(cmd), "-d", str(ex / "D" / "$Recycle.Bin"), "--csv", str(raw / "D"), "--csvf", "rbcmd.csv", "-q"]]
    assert [len(i.inputs) for i in invs] == [2, 1] and [i.label for i in invs] == ["C/$Recycle.Bin",
                                                                                 "D/$Recycle.Bin"]


def test_rbcmd_maps_rows(env):
    item, ctx, _cmd = env("RBCmd", {})
    a, b = map_rows(EzRBCmd(), ctx, FIXTURES / "RBCmd" / "rbcmd.csv")
    assert a["artifact"] == "recyclebin" and a["ts_utc"] == "2026-01-12T14:20:00+00:00"
    assert a["object_path"] == "C:\\Users\\alice\\Documents\\deleted report.txt"
    assert a["extra"]["sid"] == "S-1-5-21-1000-2000-3000-1001"
    assert a["message"] == ("recyclebin: C:\\Users\\alice\\Documents\\deleted report.txt "
                            "deleted=2026-01-12 14:20:00 size=12345")
    assert b["extra"]["sid"] == "S-1-5-21-1000-2000-3000-1002" and b["extra"]["Removed"] == "True"
    odd = write_csv(ctx.work_dir / "rb.csv", header("RBCmd", "rbcmd.csv"),
                    [{"SourceName": "C:\\x\\INFO2", "FileName": "C:\\y.txt"}])
    (c,) = map_rows(EzRBCmd(), ctx, odd)
    assert "sid" not in c["extra"] and c["ts_utc"] is None


def test_rbcmd_end_to_end_fake(env):
    item, ctx, _cmd = env("RBCmd", _RB)
    out = EzRBCmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert len(argvs(env)) == 2
    assert [r["artifact"] for r in rows_of(out)] == ["recyclebin"] * 4  # the canned CSV for each drive
    assert "2 RBCmd invocations; the command shown is the first" in out.notes


# ---- SrumECmd ---------------------------------------------------------------------------------

_SRUM = {f"{SRU}/SRUDB.dat": b"synthetic ese database", f"{SRU}/SRU.chk": b"chk",
         f"{SRU}/SRU.log": b"log", f"{SRU}/SRU00001.log": b"log", SOFTWARE: b"regf"}


def test_srumecmd_argv(env):
    item, ctx, cmd = env("SrumECmd", _SRUM)
    invs, raw = invocations(EzSrumECmd(), ctx)
    ex = ctx.extract_dir
    tmp = ctx.work_dir / "tmp"
    # --temp: SrumECmd's copy of the database and its logs goes to the step's work dir, never next to the exe
    assert [i.argv for i in invs] == [[str(cmd), "-f", str(ex / SRU / "SRUDB.dat"), "-r", str(ex / SOFTWARE),
                                       "--csv", str(raw / "C"), "--temp", str(tmp)]]
    assert tmp.is_dir()
    (ex / SOFTWARE).unlink()  # no SOFTWARE hive: no -r
    invs, raw = invocations(EzSrumECmd(), ctx)
    assert [i.argv for i in invs] == [[str(cmd), "-f", str(ex / SRU / "SRUDB.dat"), "--csv", str(raw / "C"),
                                       "--temp", str(tmp)]]


def test_srumecmd_maps_rows(env):
    item, ctx, _cmd = env("SrumECmd", {})
    d = FIXTURES / "SrumECmd"
    a, b = map_rows(EzSrumECmd(), ctx, d / "20260115000000_SrumECmd_NetworkUsages_Output.csv")
    assert a["artifact"] == "sru.network_usages" and a["ts_utc"] == "2026-01-12T14:00:00+00:00"
    assert (a["process"], a["user"]) == ("\\device\\harddiskvolume3\\temp\\run.exe", "alice")
    assert a["message"] == ("sru.network_usages: \\device\\harddiskvolume3\\temp\\run.exe "
                            "BytesReceived=1048576 BytesSent=52428800")
    assert b["user"] == "S-1-5-18"  # no UserName: the SID
    (c,) = map_rows(EzSrumECmd(), ctx, d / "20260115000000_SrumECmd_AppResourceUseInfo_Output.csv")
    assert c["artifact"] == "sru.app_resource_use_info"
    assert c["message"] == ("sru.app_resource_use_info: \\device\\harddiskvolume3\\temp\\run.exe "
                            "ForegroundBytesRead=65536 ForegroundBytesWritten=131072 "
                            "BackgroundBytesRead=0 BackgroundBytesWritten=0")
    other = write_csv(ctx.work_dir / "20260115000000_SrumECmd_vfuprov_Output.csv", ["Id", "Timestamp", "ExeInfo"],
                      [{"Id": "1", "Timestamp": "2026-01-01 00:00:00", "ExeInfo": "x.exe"}])
    (v,) = map_rows(EzSrumECmd(), ctx, other)
    assert v["artifact"] == "sru.vfuprov" and v["message"] == "sru.vfuprov: x.exe"


def test_srumecmd_end_to_end_fake(env):
    item, ctx, _cmd = env("SrumECmd", _SRUM)
    out = EzSrumECmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert len(argvs(env)) == 1 and "-r" in argvs(env)[0]
    assert sorted(r["artifact"] for r in rows_of(out)) == ["sru.app_resource_use_info", "sru.network_usages",
                                                           "sru.network_usages"]
    assert not (ctx.work_dir / "sru_copy").exists()  # a clean database is never copied


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _fake_esentutl(calls, *, ok=True, repair=True):
    def run(folder: Path, log: Path, timeout_s: float) -> ToolRun:
        calls.append(Path(folder))
        if repair:
            (Path(folder) / "repaired.marker").write_text("x", encoding="utf-8")
        return ToolRun(0 if ok else 5, False, 0.1, None)
    return run


def test_srum_dirty_db_repairs_a_copy_not_the_extract(env, monkeypatch):
    item, ctx, _cmd = env("SrumECmd", _SRUM, mode="srum_dirty")
    sru = ctx.extract_dir / SRU
    before = {p.name: _sha(p) for p in sru.iterdir()}
    for p in sru.iterdir():  # extracted evidence is read-only
        os.chmod(p, stat.S_IREAD)
    calls: list[Path] = []
    monkeypatch.setattr(ez_tools_b, "ESENTUTL", _fake_esentutl(calls))
    try:
        out = EzSrumECmd().run(item, ctx)
    finally:
        for p in sru.iterdir():
            os.chmod(p, stat.S_IREAD | stat.S_IWRITE)
    copy = ctx.work_dir / "sru_copy"
    assert out.status == "done", out.notes
    assert calls == [copy]  # esentutl ran once, on the copy
    a1, a2 = argvs(env)
    assert a1[a1.index("-f") + 1] == str(sru / "SRUDB.dat")
    assert a2[a2.index("-f") + 1] == str(copy / "SRUDB.dat")  # the retry reads the repaired copy
    assert a2[a2.index("-r") + 1] == str(ctx.extract_dir / SOFTWARE)
    assert {p.name: _sha(p) for p in sru.iterdir()} == before  # 02_extracted untouched
    assert not (sru / "repaired.marker").exists()
    assert sorted(p.name for p in copy.iterdir()) == sorted([*before, "repaired.marker"])
    assert all(os.access(p, os.W_OK) for p in copy.iterdir())  # the copy is writable for esentutl
    assert any("dirty" in n and "esentutl /r sru /i" in n and "sru_copy" in n for n in out.notes), out.notes
    assert len(rows_of(out)) == 3 and out.artifacts["engine"] == "ez"


def test_srum_dirty_db_repair_fails_is_a_limitation(env, monkeypatch):
    item, ctx, _cmd = env("SrumECmd", _SRUM, mode="srum_dirty")
    calls: list[Path] = []
    monkeypatch.setattr(ez_tools_b, "ESENTUTL", _fake_esentutl(calls, ok=False, repair=False))
    out = EzSrumECmd().run(item, ctx)
    assert len(calls) == 1 and len(argvs(env)) == 1  # no retry after a failed repair
    assert any(n.startswith("SrumECmd: C/Windows/System32/sru/SRUDB.dat is dirty")
               and "esentutl /r sru /i exited 5" in n for n in out.notes), out.notes
    # the tool failed with no rows: the Dissect fallback
    assert out.status == "partial" and out.artifacts["engine"] == "dissect-fallback"
    assert [r["artifact"] for r in rows_of(out)] == ["sru.application", "sru.network_data",
                                                     "sru.network_connectivity"]


def test_srum_still_dirty_after_repair_is_a_limitation(env, monkeypatch):
    item, ctx, _cmd = env("SrumECmd", _SRUM, mode="srum_dirty")
    calls: list[Path] = []
    monkeypatch.setattr(ez_tools_b, "ESENTUTL", _fake_esentutl(calls, repair=False))
    out = EzSrumECmd().run(item, ctx)
    assert len(calls) == 1 and len(argvs(env)) == 2  # one retry, on the copy
    assert any("still dirty after esentutl /r sru /i on a copy" in n for n in out.notes), out.notes
    assert out.artifacts["engine"] == "dissect-fallback"


def test_srum_damaged_but_not_dirty_is_not_repaired(env, monkeypatch):
    # the current SrumECmd says "if it was still dirty, the copy was repaired" after ANY error
    item, ctx, _cmd = env("SrumECmd", _SRUM)
    calls: list[Path] = []
    monkeypatch.setattr(ez_tools_b, "ESENTUTL", _fake_esentutl(calls))
    (inv,), _raw = invocations(EzSrumECmd(), ctx)
    said = ("Error processing file! Message: Unable to read beyond the end of the stream.. The transaction "
            "logs were replayed into a copy of the database and, if it was still dirty, the copy was "
            "repaired with 'esentutl.exe /p', so the database is probably damaged beyond repair")
    got = EzSrumECmd().on_no_records(inv, said, ctx, log=ctx.work_dir / "x.log", retried=False, timeout_s=60)
    assert got == (None, [], False) and calls == [] and not (ctx.work_dir / "sru_copy").exists()


# ---- SQLECmd ----------------------------------------------------------------------------------

_BROWSER = {"C/Users/alice/AppData/Local/Google/Chrome/User Data/Default/History": b"SQLite format 3\0"}


def test_sqlecmd_argv(env):
    item, ctx, cmd = env("SQLECmd", _BROWSER)
    invs, raw = invocations(EzSQLECmd(), ctx)
    tmp = ctx.work_dir / "tmp"  # the copies of the databases it opens stay in the work dir
    assert [i.argv for i in invs] == [[str(cmd), "-d", str(ctx.extract_dir), "--hunt", "--csv", str(raw),
                                       "--temp", str(tmp)]]
    assert tmp.is_dir()


def test_sqlecmd_maps_rows(env):
    item, ctx, _cmd = env("SQLECmd", {})
    d = FIXTURES / "SQLECmd"
    a, b = map_rows(EzSQLECmd(), ctx, d / ("20260115000000_ChromiumBrowser_HistoryVisits_"
                                           "1f37cc07-2b10-4c80-b845-84708e4f7429.csv"))
    assert a["artifact"] == "browser.chromium_browser_history_visits"
    assert a["ts_utc"] == "2026-01-12T14:01:00+00:00" and "ts_column" not in a["extra"]
    assert a["object_path"] == "https://www.example.com/"
    assert a["message"] == "browser.chromium_browser_history_visits: Example Domain"
    assert b["ts_utc"] == "2026-01-12T14:04:00+00:00" and b["extra"]["ts_column"] == "LastVisitedTime (UTC)"
    assert b["message"] == "browser.chromium_browser_history_visits: https://downloads.example.org/tool.zip"
    (s,) = map_rows(EzSQLECmd(), ctx, d / ("20260115000000_MicrosoftStickyNotes_NotesDB_"
                                           "afa8cd82-e364-41e9-8d5b-8ec7ff466bce.csv"))
    assert s["artifact"] == "sqlite.microsoft_sticky_notes_notes_db"
    assert s["ts_utc"] == "2026-01-10T08:00:00+00:00"  # CreatedAt
    assert s["object_path"].endswith("\\LocalState\\plum.sqlite")  # no URL: SourceFile
    assert s["message"] == "sqlite.microsoft_sticky_notes_notes_db: " + s["object_path"]
    # names without a map id (older SQLECmd), and Firefox / Edge maps
    for name, art in [("20260115000000_Firefox_History.csv", "browser.firefox_history"),
                      ("20260115000000_EdgeBrowser_NavigationHistory_4231f387-d112-458d-8a19-704e91125ea78.csv",
                       "browser.edge_browser_navigation_history")]:
        p = write_csv(ctx.work_dir / name, ["Url", "Title"], [{"Url": "https://www.example.net/", "Title": "T"}])
        (r,) = map_rows(EzSQLECmd(), ctx, p)
        assert (r["artifact"], r["object_path"], r["message"]) == (art, "https://www.example.net/", f"{art}: T")


def test_sqlecmd_ts_column_choice(env):
    item, ctx, _cmd = env("SQLECmd", {})
    cols = ["Expiry", "Name", "DateAdded", "Created", "LastVisitDate", "VisitDurationInSeconds", "URL"]
    p = write_csv(ctx.work_dir / "20260115000000_Synthetic_Things.csv", cols, [
        # the first matching column with a timestamp, in column order; Expiry never matches
        {"Expiry": "2030-01-01 00:00:00", "DateAdded": "2026-01-01 01:00:00", "Created": "2026-01-02 00:00:00"},
        # DateAdded empty, Created not a time: LastVisitDate (a fallback, recorded)
        {"Expiry": "2030-01-01 00:00:00", "Created": "unknown", "LastVisitDate": "2026-01-03 00:00:00"},
        # no matching column has a time: no timestamp
        {"Expiry": "2030-01-01 00:00:00", "VisitDurationInSeconds": "12", "Name": "2026-01-04 00:00:00"}])
    a, b, c = map_rows(EzSQLECmd(), ctx, p)
    assert a["ts_utc"] == "2026-01-01T01:00:00+00:00" and "ts_column" not in a["extra"]
    assert b["ts_utc"] == "2026-01-03T00:00:00+00:00" and b["extra"]["ts_column"] == "LastVisitDate"
    assert c["ts_utc"] is None and "ts_column" not in c["extra"]
    assert a["artifact"] == "sqlite.synthetic_things"


def test_sqlecmd_end_to_end_fake(env):
    item, ctx, _cmd = env("SQLECmd", _BROWSER)
    out = EzSQLECmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert argvs(env) == [["-d", str(ctx.extract_dir), "--hunt", "--csv", str(ctx.parsed_dir / "ez" / "SQLECmd"),
                           "--temp", str(ctx.work_dir / "tmp")]]
    assert sorted(r["artifact"] for r in rows_of(out)) == [
        "browser.chromium_browser_history_visits", "browser.chromium_browser_history_visits",
        "sqlite.microsoft_sticky_notes_notes_db"]
    # SQLECmd's ActivitiesCache map output is kept raw and counted, not loaded: ez_wxtcmd parses it
    outs = outputs(out)
    (acts,) = [o for name, o in outs.items() if "_Windows_ActivitiesCacheDB_" in name]
    assert acts.rows == 1
    assert any(n.startswith("ActivitiesCache parsed by ez_wxtcmd") for n in out.notes), out.notes


def test_sqlecmd_activitiescache_rows_only_when_wxtcmd_does_not_parse_it(env, monkeypatch):
    from dfir.parsers import dissect_windows as dw
    item, ctx, _cmd = env("SQLECmd", {})
    p = FIXTURES / "SQLECmd" / "20260115000000_Windows_ActivitiesCacheDB_d0022b46-3896-4b9f-a9e5-499241eba806.csv"
    step = EzSQLECmd()
    assert map_rows(step, ctx, p) == [] and step.__dict__["_readers"][str(p)].rows == 1
    # windows_timeline on dissect: SQLECmd's rows are loaded (nothing would duplicate them)
    step = EzSQLECmd()
    step.__dict__["_settings"] = type(ctx.settings)(workers=1, tools={},
                                                    artifact_engine={"windows_timeline": "dissect"})
    (r,) = map_rows(step, ctx, p)
    assert r["artifact"] == "sqlite.windows_activities_cache_db"
    # ez_wxtcmd not registered: loaded too
    monkeypatch.setattr(dw, "_ez_step_registered", lambda s: s != "ez_wxtcmd")
    assert len(map_rows(EzSQLECmd(), ctx, p)) == 1


# ---- WxTCmd -----------------------------------------------------------------------------------

_CDP = "AppData/Local/ConnectedDevicesPlatform"
_TL = {f"C/Users/alice/{_CDP}/L.alice/ActivitiesCache.db": b"SQLite format 3\0",
       f"C/Users/alice/{_CDP}/L.alice/ActivitiesCache.db-wal": b"wal",
       f"C/Users/bob/{_CDP}/AAD.0000/ActivitiesCache.db": b"SQLite format 3\0"}


def test_wxtcmd_argv(env):
    item, ctx, cmd = env("WxTCmd", _TL)
    invs, raw = invocations(EzWxTCmd(), ctx)
    ex = ctx.extract_dir / "C" / "Users"
    tmp = str(ctx.work_dir / "tmp")  # WxTCmd's copy of each database (and its -wal) stays in the work dir
    assert [i.argv for i in invs] == [
        [str(cmd), "-f", str(ex / "alice" / _CDP / "L.alice" / "ActivitiesCache.db"), "--csv", str(raw / "1"),
         "--temp", tmp],
        [str(cmd), "-f", str(ex / "bob" / _CDP / "AAD.0000" / "ActivitiesCache.db"), "--csv", str(raw / "2"),
         "--temp", tmp]]
    assert Path(tmp).is_dir()


def test_wxtcmd_maps_rows(env):
    item, ctx, _cmd = env("WxTCmd", {})
    d = FIXTURES / "WxTCmd"
    a, b = map_rows(EzWxTCmd(), ctx, d / "20260115000000_alice_Activity.csv")
    assert a["artifact"] == "windows_timeline.activity" and a["ts_utc"] == "2026-01-12T14:06:00+00:00"
    assert (a["process"], a["object_path"], a["user"]) == ("Microsoft.Windows.Explorer", "report.docx (Documents)",
                                                         "alice")
    assert a["message"] == ("windows_timeline: Microsoft.Windows.Explorer report.docx (Documents) "
                            "start=2026-01-12 14:06:00 end=2026-01-12 14:16:00")
    assert b["object_path"] is None and b["extra"]["ClipboardPayload"].startswith("[{")
    assert b["message"] == "windows_timeline: C:\\Windows\\System32\\notepad.exe  start=2026-01-12 14:20:00 end="
    p, q = map_rows(EzWxTCmd(), ctx, d / "20260115000000_alice_Activity_PackageIDs.csv")
    assert p["artifact"] == "windows_timeline.package" and p["ts_utc"] == "2026-02-11T14:16:00+00:00"
    assert p["message"] == ("windows_timeline.package: C:\\Windows\\System32\\notepad.exe platform=x_exe_path "
                            "expires=2026-02-11 14:16:00")
    (o,) = map_rows(EzWxTCmd(), ctx, d / "20260115000000_alice_ActivityOperations.csv")
    assert o["artifact"] == "windows_timeline.operation" and o["ts_utc"] == "2026-01-12T14:30:00+00:00"
    # the brief's name for the package CSV, and a run on a database outside any Users folder (no user)
    old = write_csv(ctx.work_dir / "20260115000000_ActivityPackageId.csv", ["Id", "Platform", "Name", "Expires"],
                    [{"Name": "x", "Expires": "2026-01-01 00:00:00"}])
    (r,) = map_rows(EzWxTCmd(), ctx, old)
    assert r["artifact"] == "windows_timeline.package" and r["user"] is None


def test_wxtcmd_end_to_end_fake(env):
    item, ctx, _cmd = env("WxTCmd", {k: v for k, v in _TL.items() if "alice" in k})
    out = EzWxTCmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert len(argvs(env)) == 1
    assert sorted(r["artifact"] for r in rows_of(out)) == [
        "windows_timeline.activity", "windows_timeline.activity", "windows_timeline.operation",
        "windows_timeline.package", "windows_timeline.package"]


# ---- RecentFileCacheParser --------------------------------------------------------------------

_BCF = {"C/Windows/AppCompat/Programs/RecentFileCache.bcf": b"\xfe\xff\xee\xff synthetic"}


def test_recentfilecacheparser_argv(env):
    item, ctx, cmd = env("RecentFileCacheParser", _BCF)
    invs, raw = invocations(EzRecentFileCacheParser(), ctx)
    bcf = ctx.extract_dir / "C" / "Windows" / "AppCompat" / "Programs" / "RecentFileCache.bcf"
    assert [i.argv for i in invs] == [[str(cmd), "-f", str(bcf), "--csv", str(raw / "C"),
                                       "--csvf", "recentfilecache.csv"]]


def test_recentfilecacheparser_maps_rows(env):
    item, ctx, _cmd = env("RecentFileCacheParser", {})
    a, b = map_rows(EzRecentFileCacheParser(), ctx, FIXTURES / "RecentFileCacheParser" / "recentfilecache.csv")
    assert a["artifact"] == "recentfilecache" and a["ts_utc"] is None
    assert a["object_path"] == "c:\\program files\\synthetic\\app.exe"
    assert a["message"] == "recentfilecache: c:\\program files\\synthetic\\app.exe"
    assert b["object_path"] == "c:\\temp\\run.exe"


def test_recentfilecacheparser_end_to_end_fake(env):
    item, ctx, _cmd = env("RecentFileCacheParser", _BCF)
    out = EzRecentFileCacheParser().run(item, ctx)
    assert out.status == "done", out.notes
    assert [r["artifact"] for r in rows_of(out)] == ["recentfilecache"] * 2
    assert outputs(out)["recentfilecache.csv"].rows == 2
