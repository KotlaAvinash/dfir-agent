"""EZ step framework + PECmd, run against a fake PECmd (.cmd launcher -> tests/eztools/fake_ez.py).
Every path lives under ``tmp_path / "case dir"`` (spaces)."""
from __future__ import annotations

import json
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # tests/: eztools.fake_ez, toolreg.fakes

from eztools.fake_ez import FORMULA, install_fake_ez  # noqa: E402

from dfir.intake.manifest import EvidenceItem  # noqa: E402
from dfir.parsers import dissect_windows as dw  # noqa: E402
from dfir.parsers import ez_step  # noqa: E402
from dfir.parsers.ez_step import EzPECmd, EzStep  # noqa: E402
from dfir.pipeline.base import StepContext, get_parser  # noqa: E402
from dfir.settings import Settings  # noqa: E402
from dfir.toolreg import status as tstatus  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="EZ tools are Windows tools")


class _Rec:
    def __init__(self, d):
        self.d = d

    def _asdict(self):
        return dict(self.d)


class _FakeTarget:
    os = "windows"
    hostname = "FAKEHOST"
    opened: list = []

    @classmethod
    def open(cls, path):
        cls.opened.append(path)
        return cls()

    def get_function(self, name):
        from dissect.target.exceptions import UnsupportedPluginError
        if name != "prefetch":
            raise UnsupportedPluginError("nope")
        return object(), lambda: iter([_Rec({"ts": datetime(2024, 1, 1), "name": "A.EXE"}),
                                       _Rec({"ts": datetime(2024, 1, 2), "name": "B.EXE"})])


@pytest.fixture
def env(tmp_path, monkeypatch):
    tstatus.clear_caches()
    _FakeTarget.opened = []
    monkeypatch.setattr(dw, "Target", _FakeTarget)
    base = tmp_path / "case dir"
    base.mkdir()
    record = base / "argv log.jsonl"
    monkeypatch.setenv("FAKE_EZ_RECORD", str(record))
    monkeypatch.setenv("FAKE_EZ_TOOL", "PECmd")

    def make(mode="ok", *, pf=True, installed=True, engine=None, timeout_s=300, signature="Valid"):
        monkeypatch.setenv("FAKE_EZ_MODE", mode)
        tools = base / "dfir tools"
        cmd = install_fake_ez(tools, signature=signature) if installed else None
        case = base / "my case"
        ex = case / "02_extracted" / "E001 label"
        pre = ex / "C" / "Windows" / "Prefetch"
        pre.mkdir(parents=True, exist_ok=True)
        if pf:
            (pre / "ALPHA.EXE-0000AAAA.pf").write_bytes(b"SCCA synthetic")
        (ex / "_index.csv").write_text("x\n", encoding="utf-8")  # not a drive folder
        work = case / "work" / "E001" / "ez_pecmd"
        work.mkdir(parents=True, exist_ok=True)
        st = Settings(workers=1, tools={}, tools_dir=tools, artifact_engine=engine or {})
        ctx = StepContext(case, work, st, extract_dir=ex, parsed_dir=case / "03_parsed" / "E001 label",
                          timeout_s=timeout_s)
        item = EvidenceItem("E001", base / "image.E01", host="HOST1")
        return item, ctx, cmd, pre

    make.record = record
    return make


def _rows(out):
    return [json.loads(x) for x in Path(out.rows_file).read_text(encoding="utf-8").splitlines()]


def _argvs(env):
    if not env.record.is_file():
        return []
    return [json.loads(x) for x in env.record.read_text(encoding="utf-8").splitlines()]


def _outputs(out):
    return {Path(o.path).name: o for o in out.outputs}


def test_registered_with_step_name():
    assert isinstance(get_parser("ez_pecmd"), EzPECmd)
    assert EzPECmd.tool == "PECmd" and EzPECmd.name == "ez_pecmd"


def test_pecmd_ok_rows_and_outputs(env):
    item, ctx, cmd, pre = env("ok")
    raw = ctx.parsed_dir / "ez" / "PECmd"
    (raw / "C").mkdir(parents=True)
    (raw / "C" / "stale.csv").write_text("A\n1\n", encoding="utf-8")  # an earlier run's CSV
    out = EzPECmd().run(item, ctx)
    assert out.status == "done", out.notes
    csv_dir = raw / "C"
    assert _argvs(env) == [["-d", str(pre), "--csv", str(csv_dir), "--csvf", "pecmd.csv", "-q"]]
    assert out.command == [str(cmd), "-d", str(pre), "--csv", str(csv_dir), "--csvf", "pecmd.csv", "-q"]
    assert (out.tool, out.tool_version) == ("PECmd", "1.0.0")
    assert out.artifacts == {"host": "HOST1", "raw_dir": str(raw), "engine": "ez"}
    assert not (csv_dir / "stale.csv").exists()
    rows = _rows(out)
    assert len(rows) == 10
    main = [r for r in rows if r["artifact"] == "prefetch"]
    runs = [r for r in rows if r["artifact"] == "prefetch.run"]
    assert len(main) == 4 and len(runs) == 6
    d = next(r for r in main if r["process"] == "DELTA.EXE")
    assert d["ts_utc"] == "2026-01-05T12:30:00.123456+00:00" and d["ts_source_tz"] == "UTC"
    assert d["event_type"] == "prefetch" and d["host"] == "HOST1"
    assert d["object_path"] == "C:\\Windows\\Prefetch\\DELTA.EXE-0000DDDD.pf"
    assert d["message"] == "prefetch: DELTA.EXE run_count=1 last_run=2026-01-05 12:30:00.1234567"
    rel = "my case/03_parsed/E001 label/ez/PECmd/C/pecmd.csv"
    assert d["raw_ref"] == f"E001:ez:PECmd:{Path(rel).relative_to('my case').as_posix()}#L5"
    assert d["extra"]["RunCount"] == "1" and d["extra"]["line"] == 5
    r = runs[0]
    assert r["ts_utc"] == "2026-01-05T12:30:00+00:00" and r["event_type"] == "execution"
    assert r["process"].endswith("\\TEMP\\DELTA.EXE")
    assert r["message"] == f"prefetch.run: {r['process']} ran"
    assert r["raw_ref"].endswith("/ez/PECmd/C/pecmd_Timeline.csv#L2")
    outs = _outputs(out)
    assert (outs["rows.jsonl"].format, outs["rows.jsonl"].rows) == ("jsonl", 10)
    assert (outs["pecmd.csv"].format, outs["pecmd.csv"].rows) == ("csv", 4)
    assert (outs["pecmd_Timeline.csv"].format, outs["pecmd_Timeline.csv"].rows) == ("csv", 6)
    assert outs["pecmd.log"].format == "text"
    assert out.log_file == ctx.work_dir / "pecmd.log"
    assert "fake PECmd processing" in out.log_file.read_text(encoding="utf-8")


def test_pecmd_notes_prefetch_files_it_could_not_parse(env):
    item, ctx, _cmd, pre = env("ok")
    for i in range(4):  # 5 .pf in, 4 records out (the fake's canned CSV)
        (pre / f"EXTRA{i}.EXE-0000000{i}.pf").write_bytes(b"SCCA synthetic")
    stale_log = ctx.parsed_dir / "ez" / "PECmd" / "C" / "20260101000000_PECmd_1.0_ConsoleLog.txt"
    stale_log.parent.mkdir(parents=True)
    stale_log.write_text("old", encoding="utf-8")
    out = EzPECmd().run(item, ctx)
    assert out.status == "done"
    assert "PECmd parsed 4 of 5 .pf file(s) in C/Windows/Prefetch; see pecmd.log for the failed ones" \
        in out.notes
    assert not stale_log.exists()  # an earlier run's console log goes with its CSVs


def test_pecmd_nonzero_exit_partial(env):
    item, ctx, _cmd, _pre = env("exit2_partial")
    out = EzPECmd().run(item, ctx)
    assert out.status == "partial"
    assert len(_rows(out)) == 4
    note = next(n for n in out.notes if "exited 2" in n)
    assert "line 11: something broke" in note and "line 4:" in note and "line 3:" not in note
    assert "\x1b" not in note


def test_pecmd_timeout_partial(env, monkeypatch):
    monkeypatch.setattr(ez_step, "_MIN_TIMEOUT_S", 1)
    monkeypatch.setattr(ez_step, "_MARGIN_S", 0)
    item, ctx, _cmd, _pre = env("sleep", timeout_s=5)
    t0 = time.monotonic()
    out = EzPECmd().run(item, ctx)
    assert time.monotonic() - t0 < 60  # the 600 s sleeper was killed
    assert out.status == "partial", out.notes
    assert len(_rows(out)) == 2  # the half CSV written before the kill
    assert any("timed out after 5" in n and "working..." in n for n in out.notes)


def test_pecmd_tool_fails_without_rows_falls_back_partial(env):
    # Ruling B: the tool ran and failed with no rows: Dissect parses the artifact too
    item, ctx, cmd, pre = env("crash")
    out = EzPECmd().run(item, ctx)
    assert out.status == "partial", out.notes
    assert any("exited 3" in n and "fatal: synthetic crash" in n for n in out.notes)
    assert "PECmd failed with no rows; parsed with Dissect plugins prefetch instead" in out.notes
    assert [r["artifact"] for r in _rows(out)] == ["prefetch", "prefetch"]
    assert out.artifacts["engine"] == "dissect-fallback"
    assert out.artifacts["ez_command"][:3] == [str(cmd), "-d", str(pre)]
    assert out.log_file == ctx.work_dir / "pecmd.log"
    names = {Path(o.path).name: o for o in out.outputs}
    assert names["rows.jsonl"].rows == 2 and "pecmd.log" in names and "dissect.log" in names


def test_pecmd_tool_fails_and_fallback_finds_nothing_is_failed(env, monkeypatch):
    def unsupported(self, name):
        from dissect.target.exceptions import UnsupportedPluginError
        raise UnsupportedPluginError("nope")

    monkeypatch.setattr(_FakeTarget, "get_function", unsupported)
    item, ctx, _cmd, _pre = env("crash")
    out = EzPECmd().run(item, ctx)
    assert out.status == "failed" and _rows(out) == []
    assert any("exited 3" in n for n in out.notes)


def test_pecmd_engine_both_unavailable_gives_no_fallback_rows(env):
    # Important 1: under `both` the dissect_<group> step already runs the plugin
    item, ctx, _cmd, _pre = env("ok", installed=False, engine={"prefetch": "both"})
    out = EzPECmd().run(item, ctx)
    assert out.status == "done" and _rows(out) == []
    assert _FakeTarget.opened == []
    assert "artifact_engine both for prefetch: parsed with Dissect by the dissect_execution step, " \
           "not again here" in out.notes
    assert out.notes[0].startswith("PECmd unavailable (not_installed: ")


def test_status_or_inputs_error_falls_back(env, monkeypatch):
    # Minor 2: an exception from tool_status / inputs / the registry never escapes run()
    item, ctx, _cmd, _pre = env("ok")

    def boom(*a, **k):
        raise RuntimeError("status broke")

    with monkeypatch.context() as m:
        m.setattr(ez_step, "tool_status", boom)
        out = EzPECmd().run(item, ctx)
    assert out.notes[0] == ("PECmd unavailable (error: RuntimeError: status broke); "
                            "parsed with Dissect plugins prefetch instead")
    assert out.artifacts["engine"] == "dissect-fallback" and len(_rows(out)) == 2
    with monkeypatch.context() as m:
        m.setattr(EzPECmd, "inputs", lambda self, c, r: boom())
        out = EzPECmd().run(item, ctx)
    assert out.notes[0].startswith("PECmd unavailable (error: RuntimeError: status broke)")
    assert _argvs(env) == []


def test_deadline_skips_remaining_invocations_and_keeps_rows(env, monkeypatch):
    # Minor 4: one deadline for the step; an invocation past it is not run
    monkeypatch.setattr(ez_step, "_MIN_TIMEOUT_S", 1)
    monkeypatch.setattr(ez_step, "_MARGIN_S", 0)
    monkeypatch.setattr(ez_step, "_MIN_INVOCATION_S", 1)
    item, ctx, _cmd, _pre = env("sleep", timeout_s=4)
    d_pre = ctx.extract_dir / "D" / "Windows" / "Prefetch"
    d_pre.mkdir(parents=True)
    (d_pre / "ZULU.EXE-0000ZZZZ.pf").write_bytes(b"SCCA synthetic")
    out = EzPECmd().run(item, ctx)
    assert out.status == "partial", out.notes
    assert len(_rows(out)) == 2  # the first invocation's half CSV
    assert len(_argvs(env)) == 1
    assert any(n.startswith("PECmd timed out after 4s on C/Windows/Prefetch") for n in out.notes)
    assert ("1 PECmd invocation(s) not run (D/Windows/Prefetch): the step's tool time budget of 4s "
            "was used up") in out.notes


def test_timeout_with_no_time_left_skips_the_dissect_fallback(env, monkeypatch):
    from dfir.toolreg.proc import ToolRun
    monkeypatch.setattr(ez_step, "run_tool", lambda *a, **k: ToolRun(None, True, 0.1, "timed out after 60s"))
    item, ctx, _cmd, _pre = env("ok")
    with monkeypatch.context() as m:  # what is left of the tools' budget is below the minimum
        m.setattr(ez_step, "_MIN_INVOCATION_S", 10**6)
        out = EzPECmd().run(item, ctx)
    assert out.status == "failed" and _FakeTarget.opened == []
    assert any(n.startswith("PECmd timed out after") for n in out.notes)
    assert out.notes[-1] == ("PECmd timed out and the step's tool time budget is used up: "
                             "the Dissect fallback was not run")
    # time left: the fallback runs as before
    out = EzPECmd().run(item, ctx)
    assert out.artifacts["engine"] == "dissect-fallback" and out.status == "partial"
    assert len(_FakeTarget.opened) == 1


def test_pecmd_object_path_is_the_path_in_the_image(env, tmp_path):
    # Ruling A: SourceFilename is the host path of the copy; object_path is the in-image path
    item, ctx, _cmd, pre = env("ok")
    host_copy = str(pre / "ALPHA.EXE-0000AAAA.pf").replace("\\", "/", 3)  # mixed separators
    csv_path = tmp_path / "case dir" / "pecmd.csv"
    csv_path.write_text("SourceFilename,ExecutableName,RunCount,LastRun\r\n"
                        f"\"{host_copy}\",ALPHA.EXE,1,2026-01-02 03:04:05\r\n", encoding="utf-8")
    step = EzPECmd()
    step.__dict__["_extract_dir"] = ctx.extract_dir
    (row,) = list(step.map_csv(csv_path, "pecmd.csv", "E001", "HOST1"))
    assert row["object_path"] == r"C:\Windows\Prefetch\ALPHA.EXE-0000AAAA.pf"
    assert row["extra"]["SourceFilename"] == host_copy


def test_pecmd_unavailable_falls_back_to_dissect(env):
    item, ctx, _cmd, _pre = env("ok", installed=False)
    out = EzPECmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert _argvs(env) == []
    assert out.notes[0].startswith("PECmd unavailable (not_installed: ")
    assert out.notes[0].endswith("; parsed with Dissect plugins prefetch instead")
    assert (out.tool, out.artifacts["engine"]) == ("dissect.target", "dissect-fallback")
    assert out.tool_version == dw._version()
    rows = _rows(out)
    assert [r["artifact"] for r in rows] == ["prefetch", "prefetch"]
    assert rows[0]["host"] == "HOST1" and rows[0]["process"] == "A.EXE"
    assert _FakeTarget.opened == [item.path]
    assert _outputs(out)["rows.jsonl"].rows == 2


@pytest.mark.parametrize("how", ["bad_signature", "changed"])
def test_pecmd_present_but_unrunnable_falls_back(env, how):
    item, ctx, cmd, _pre = env("ok", signature="NotSigned" if how == "bad_signature" else "Valid")
    if how == "changed":
        cmd.write_text(cmd.read_text(encoding="utf-8") + "rem changed\r\n", encoding="utf-8")
    out = EzPECmd().run(item, ctx)
    assert _argvs(env) == []
    assert out.notes[0].startswith(f"PECmd unavailable ({how}: ")
    assert out.artifacts["engine"] == "dissect-fallback" and len(_rows(out)) == 2


def test_pecmd_engine_dissect_skips(env):
    item, ctx, _cmd, _pre = env("ok", engine={"prefetch": "dissect"})
    out = EzPECmd().run(item, ctx)
    assert out.status == "done" and out.rows_file is None
    assert out.notes == ["artifact_engine is dissect for prefetch: parsed by the dissect_execution step"]
    assert _argvs(env) == [] and _FakeTarget.opened == []


def test_pecmd_engine_both_runs_the_tool(env):
    item, ctx, _cmd, _pre = env("ok", engine={"prefetch": "both"})
    out = EzPECmd().run(item, ctx)
    assert out.status == "done" and len(_rows(out)) == 10


def test_pecmd_no_inputs_notes_and_falls_back(env):
    item, ctx, _cmd, _pre = env("ok", pf=False)
    out = EzPECmd().run(item, ctx)
    assert _argvs(env) == []
    assert out.notes[0] == "no PECmd input in 02_extracted; parsed with Dissect plugins prefetch instead"
    assert out.artifacts["engine"] == "dissect-fallback" and len(_rows(out)) == 2


def test_pecmd_nocsv_is_done_no_data(env):
    item, ctx, _cmd, _pre = env("nocsv")
    out = EzPECmd().run(item, ctx)
    assert out.status == "done"
    assert "no data: PECmd found no records" in out.notes
    assert _rows(out) == []


def test_pecmd_hostile_csv_rows_kept_verbatim(env):
    item, ctx, _cmd, _pre = env("hostile")
    out = EzPECmd().run(item, ctx)
    assert out.status == "done", out.notes
    rows = _rows(out)
    assert len(rows) == 3
    q, f, b = rows
    assert q["process"] == 'Q "quoted" .EXE' and q["extra"]["FilesLoaded"] == "line one\r\nline two"
    assert q["raw_ref"].endswith("pecmd.csv#L2")
    assert f["raw_ref"].endswith("pecmd.csv#L4")  # the record after a two-line record
    assert f["process"] == FORMULA and f["extra"]["ExecutableName"] == FORMULA
    assert f["extra"]["FilesLoaded"] == "y" * 4000 + "…[truncated]"
    assert b["process"] == "BAD\ufffd.EXE"
    raw = ctx.parsed_dir / "ez" / "PECmd" / "C" / "pecmd.csv"
    assert len(raw.read_bytes()) > 1 << 20  # the raw CSV on disk is untouched


def test_pecmd_dirty_output_counts_malformed_records(env):
    item, ctx, _cmd, _pre = env("dirty")
    out = EzPECmd().run(item, ctx)
    assert out.status == "done", out.notes
    assert len(_rows(out)) == 3 + 5
    assert any("pecmd.csv: 1 malformed record(s) skipped" in n for n in out.notes)
    assert any("pecmd_Timeline.csv: 1 malformed record(s) skipped" in n for n in out.notes)


def test_no_fallback_plugin_notes_key_not_parsed(env):
    class _Jle(EzStep):
        name = "ez_jle_test"
        tool = "JLECmd"

    item, ctx, _cmd, _pre = env("ok", installed=False)
    out = _Jle().run(item, ctx)
    assert out.status == "done"
    assert "JLECmd unavailable and Dissect has no jumplist plugin: jump lists not parsed" in out.notes
    assert _rows(out) == [] and _FakeTarget.opened == []


def test_describe_and_resume_key(env):
    item, ctx, cmd, pre = env("ok")
    info = EzPECmd().describe(item, ctx)
    assert info["tool"] == "PECmd" and info["tool_version"] == "1.0.0"
    assert info["command"][:3] == [str(cmd), "-d", str(pre)]
    key = EzPECmd().resume_key(item, ctx.settings)
    st = tstatus.tool_status("PECmd", ctx.settings)
    assert key == f"ez:PECmd:1.0.0:{st.exe_sha256[:16]}::prefetch=ez:"
    ctx.settings.tools_dir = ctx.settings.tools_dir.parent / "nowhere"
    assert EzPECmd().resume_key(item, ctx.settings) == "ez:PECmd:unavailable:not_installed:prefetch=ez"
