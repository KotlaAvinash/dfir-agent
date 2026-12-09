import csv
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from dfir.intake.manifest import EvidenceItem
from dfir.parsers import hayabusa as hb
from dfir.parsers.hayabusa import Hayabusa, build_argv, csv_to_rows
from dfir.pipeline.base import StepContext
from dfir.settings import Settings

FIXTURE = Path(__file__).parent.parent / "fixtures" / "hayabusa_verbose.csv"
REAL_EXE = Path(__file__).parents[2] / "tools" / "hayabusa" / "hayabusa.exe"


def test_csv_to_rows_maps_fields():
    rows = list(csv_to_rows(FIXTURE, "E001"))
    assert len(rows) == 5 and all(r["kind"] == "detection" for r in rows)
    r = rows[0]
    assert r["severity"] in {"info", "low", "medium", "high", "critical"}
    assert r["event"]["raw_ref"].startswith("E001:")
    assert all(t.startswith("T") for t in r["mitre"])
    assert r["rule_id"] == "e5a59479-4ded-f6c3-ab4d-8d464128fbb2"
    assert r["rule_name"].startswith("Change PowerShell Policies")
    ev = r["event"]
    assert ev["ts_utc"] == "2024-03-01T10:00:00+00:00" and ev["host"] == "WS01"
    assert ev["artifact"] == "hayabusa" and ev["event_type"] == "PwSh:4104"
    assert ev["raw_ref"] == "E001:PwSh:4104#133990"
    assert ev["source_file"].endswith("Microsoft-Windows-PowerShell_Operational.evtx")
    assert ev["message"].startswith(r["rule_name"] + " | ScriptBlock:")
    assert ev["extra"]["RuleID"] == r["rule_id"]
    assert [x["severity"] for x in rows] == ["medium", "high", "critical", "low", "info"]
    assert rows[1]["mitre"] == ["T1059.001", "T1027.010"]
    assert rows[3]["mitre"] == []
    json.dumps(rows)  # JSON-serialisable


def test_rule_id_falls_back_to_title(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text('Timestamp,RuleTitle,Level,Computer,Channel,EventID,MitreTags,RecordID,Details\n'
                 '2024-03-01 10:00:00.000 +00:00,My Rule,crit,H,Sec,1,T1003,9,d\n', encoding="utf-8")
    r = next(csv_to_rows(p, "E9"))
    assert r["rule_id"] == "My Rule" and r["severity"] == "critical" and r["mitre"] == ["T1003"]


def test_argv_flags(tmp_path):
    a = build_argv(Path("C:/x y/hayabusa.exe"), tmp_path / "ev dir", tmp_path / "o.csv")
    assert a[0] == str(Path("C:/x y/hayabusa.exe")) and a[1] == "dfir-timeline"
    for f in ("-w", "-U", "-C", "-q", "-K", "-N"):
        assert f in a
    assert a[a.index("-p") + 1] == "verbose"
    assert a[a.index("-d") + 1] == str(tmp_path / "ev dir")
    assert a[a.index("-o") + 1] == str(tmp_path / "o.csv")
    assert "update-rules" not in a


def _dummy_exe(tmp_path):
    """A stand-in hayabusa.exe (subprocess is faked), so tests need no tools/ folder."""
    exe = tmp_path / "hbtool" / "hayabusa.exe"
    exe.parent.mkdir(exist_ok=True)
    if not exe.exists():
        exe.write_bytes(b"MZ")
    return exe


def _ctx(tmp_path, evtx_dir, timeout=7200, exe=None):
    st = Settings(workers=1, tools={"hayabusa": exe or _dummy_exe(tmp_path)}, step_timeout_s=timeout)
    deps = {} if evtx_dir is None else {"dissect_evtx_extract": {"evtx_dir": str(evtx_dir), "host": "H"}}
    ctx = StepContext(case_dir=tmp_path, work_dir=tmp_path / "work", settings=st, dep_artifacts=deps)
    return EvidenceItem(evidence_id="E001", path=tmp_path / "x.E01"), ctx


def test_missing_evtx_dir_fails_cleanly(tmp_path):
    item, ctx = _ctx(tmp_path, None)
    out = Hayabusa().run(item, ctx)
    assert out.status == "failed" and out.notes == ["no EVTX to scan"]
    empty = tmp_path / "empty"
    empty.mkdir()
    item, ctx = _ctx(tmp_path, empty)
    assert Hayabusa().run(item, ctx).notes == ["no EVTX to scan"]
    item, ctx = _ctx(tmp_path, tmp_path / "nonexistent")
    assert Hayabusa().run(item, ctx).status == "failed"


class _Fake:
    """Replaces subprocess.run: optionally writes the CSV, then returns an exit code."""

    def __init__(self, code=0, csv_text=None, raise_timeout=False, log_text=""):
        self.code, self.csv_text, self.raise_timeout, self.log_text = code, csv_text, raise_timeout, log_text
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if argv[1] == "help":
            return subprocess.CompletedProcess(argv, 0, stdout="Hayabusa v9.9.9 - Test\n", stderr="")
        kw["stdout"].write(self.log_text)
        if self.raise_timeout:
            raise subprocess.TimeoutExpired(argv, kw["timeout"])
        if self.csv_text is not None:
            Path(argv[argv.index("-o") + 1]).write_text(self.csv_text, encoding="utf-8")
        return subprocess.CompletedProcess(argv, self.code)


@pytest.fixture
def evtx(tmp_path):
    d = tmp_path / "evtx"
    d.mkdir()
    (d / "Security.evtx").write_bytes(b"x")
    return d


def _run(tmp_path, evtx, monkeypatch, fake, timeout=7200):
    monkeypatch.setattr(hb.subprocess, "run", fake)
    item, ctx = _ctx(tmp_path, evtx, timeout)
    return Hayabusa().run(item, ctx), ctx


def test_exit_zero_with_csv_is_done(tmp_path, evtx, monkeypatch):
    fake = _Fake(0, FIXTURE.read_text(encoding="utf-8"))
    out, ctx = _run(tmp_path, evtx, monkeypatch, fake)
    assert out.status == "done" and out.tool == "hayabusa" and out.tool_version.startswith("9.9.9 rules:")
    rows = [json.loads(x) for x in out.rows_file.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 5 and rows[0]["kind"] == "detection"
    assert out.artifacts["csv"] == str(ctx.work_dir / "hayabusa.csv")
    run_call = [c for c in fake.calls if c[0][1] == "dfir-timeline"][0]
    kw = run_call[1]
    assert isinstance(run_call[0], list) and not kw.get("shell")
    assert kw["timeout"] == 7140 and kw["stdin"] == subprocess.DEVNULL
    assert Path(kw["cwd"]) == _dummy_exe(tmp_path).resolve().parent
    assert (ctx.work_dir / "hayabusa.log").exists()
    assert out.command == run_call[0]  # I4: the real argv goes to custody


def test_timeout_has_floor_of_60(tmp_path, evtx, monkeypatch):
    fake = _Fake(0, FIXTURE.read_text(encoding="utf-8"))
    _run(tmp_path, evtx, monkeypatch, fake, timeout=90)
    assert [c for c in fake.calls if c[0][1] == "dfir-timeline"][0][1]["timeout"] == 60


def test_header_only_csv_is_done_no_detections(tmp_path, evtx, monkeypatch):
    header = FIXTURE.read_text(encoding="utf-8").splitlines()[0] + "\n"
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(0, header))
    assert out.status == "done" and "no detections" in out.notes
    assert out.rows_file.read_text(encoding="utf-8") == ""


def test_nonzero_without_csv_fails_with_log_tail(tmp_path, evtx, monkeypatch):
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(3, None, log_text="line1\nboom happened\n"))
    assert out.status == "failed" and any("boom happened" in n for n in out.notes)


def test_nonzero_with_csv_is_partial(tmp_path, evtx, monkeypatch):
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(1, FIXTURE.read_text(encoding="utf-8")))
    assert out.status == "partial" and out.rows_file is not None


def test_timeout_marks_failed(tmp_path, evtx, monkeypatch):
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(raise_timeout=True), timeout=200)
    assert out.status == "failed" and "hayabusa timed out after 140s" in out.notes


def test_missing_exe_fails(tmp_path, evtx):
    item, ctx = _ctx(tmp_path, evtx, exe=tmp_path / "nope.exe")
    out = Hayabusa().run(item, ctx)
    assert out.status == "failed" and any("not found" in n for n in out.notes)


@pytest.mark.slow
@pytest.mark.skipif(not REAL_EXE.exists(), reason="hayabusa not installed")
def test_real_hayabusa_on_exported_evtx(tmp_path):
    d = tmp_path / "evtx dir"
    d.mkdir()
    dest = d / "Setup.evtx"
    src = Path(r"C:\Windows\System32\winevt\Logs\Setup.evtx")
    try:
        shutil.copy(src, dest)
    except OSError:
        r = subprocess.run(["wevtutil", "epl", "Setup", str(dest)], capture_output=True)
        if r.returncode != 0:
            pytest.skip("cannot obtain a sample EVTX")
    item, ctx = _ctx(tmp_path, d, exe=REAL_EXE)
    out = Hayabusa().run(item, ctx)
    assert out.status in ("done", "partial"), out.notes
    assert out.tool_version not in ("", "unknown")
    csv_path = Path(out.artifacts["csv"])
    text = csv_path.read_text(encoding="utf-8") if csv_path.exists() else ""
    # hayabusa writes no header at all when nothing matched
    assert text == "" or text.startswith('"Timestamp","RuleTitle"')
    rows = [json.loads(x) for x in out.rows_file.read_text(encoding="utf-8").splitlines()]
    assert all(r["kind"] == "detection" and r["event"]["ts_utc"].endswith("+00:00") for r in rows)


def test_relative_paths_become_absolute_in_argv(tmp_path, monkeypatch):
    # Regression (C1): hayabusa runs with cwd=its own dir, so relative -d/-o resolved
    # under tools/hayabusa and it reported "No .evtx files were found".
    monkeypatch.chdir(tmp_path)
    rel_evtx = Path("cases") / "c" / "work" / "E001" / "evtx"
    rel_evtx.mkdir(parents=True)
    (rel_evtx / "Security.evtx").write_bytes(b"x")
    fake = _Fake(0, FIXTURE.read_text(encoding="utf-8"))
    monkeypatch.setattr(hb.subprocess, "run", fake)
    st = Settings(workers=1, tools={"hayabusa": _dummy_exe(tmp_path)}, step_timeout_s=7200)
    ctx = StepContext(case_dir=Path("cases") / "c", work_dir=Path("cases") / "c" / "work" / "E001" / "hb",
                      settings=st, dep_artifacts={"dissect_windows": {"evtx_dir": str(rel_evtx)}})
    out = Hayabusa().run(EvidenceItem(evidence_id="E001", path=Path("x.E01")), ctx)
    assert out.status == "done", out.notes
    argv = [c for c in fake.calls if c[0][1] == "dfir-timeline"][0][0]
    d, o = Path(argv[argv.index("-d") + 1]), Path(argv[argv.index("-o") + 1])
    assert d.is_absolute() and d == rel_evtx.resolve()
    assert o.is_absolute() and o.parent == (tmp_path / "cases" / "c" / "work" / "E001" / "hb").resolve()


def test_hayabusa_timeout_is_step_timeout_minus_60(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    evtx_dir = tmp_path / "evtx"
    evtx_dir.mkdir()
    (evtx_dir / "Security.evtx").write_bytes(b"x")
    fake = _Fake(0, FIXTURE.read_text(encoding="utf-8"))
    monkeypatch.setattr(hb.subprocess, "run", fake)
    st = Settings(workers=1, tools={"hayabusa": _dummy_exe(tmp_path)}, step_timeout_s=7200)
    ctx = StepContext(case_dir=tmp_path, work_dir=tmp_path / "work", settings=st,
                      dep_artifacts={"dissect_windows": {"evtx_dir": str(evtx_dir)}}, timeout_s=900)
    Hayabusa().run(EvidenceItem(evidence_id="E001", path=Path("x.E01")), ctx)
    runs = [c for c in fake.calls if c[0][1] == "dfir-timeline"]
    assert runs[0][1]["timeout"] == 840


def test_build_argv_resolves_paths(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    a = build_argv(Path("C:/h/hayabusa.exe"), Path("rel/evtx"), Path("rel/o.csv"))
    assert a[a.index("-d") + 1] == str(tmp_path.resolve() / "rel" / "evtx")
    assert a[a.index("-o") + 1] == str(tmp_path.resolve() / "rel" / "o.csv")


def test_log_tail_strips_ansi(tmp_path, evtx, monkeypatch):
    # M3: colour codes from hayabusa's log must not leak into notes / the report.
    out, _ = _run(tmp_path, evtx, monkeypatch,
                  _Fake(3, None, log_text="\x1b[38;2;255;0;0mERROR\x1b[0m no rules\x1b]0;t\x07\n"))
    note = next(n for n in out.notes if "exited 3" in n)
    assert "\x1b" not in note and "\x07" not in note and "ERROR no rules" in note


def test_hayabusa_declares_csv_log_rows(tmp_path, evtx, monkeypatch):
    out, ctx = _run(tmp_path, evtx, monkeypatch, _Fake(0, FIXTURE.read_text(encoding="utf-8"),
                                                        log_text="scanning\n"))
    by = {o.file: o for o in out.outputs}
    assert by["rows.jsonl"].format == "jsonl" and by["rows.jsonl"].rows == 5
    assert by["hayabusa.csv"].format == "csv" and by["hayabusa.csv"].rows == 5
    assert by["hayabusa.log"].format == "text"
    assert out.log_file == ctx.work_dir.resolve() / "hayabusa.log"


def test_hayabusa_failed_run_still_points_at_log(tmp_path, evtx, monkeypatch):
    out, ctx = _run(tmp_path, evtx, monkeypatch, _Fake(3, None, log_text="boom\n"))
    assert out.status == "failed" and out.log_file == ctx.work_dir.resolve() / "hayabusa.log"


# --- final review fixes (M2): every return path after the run declares what it wrote ------

def _files(out):
    return {o.file: o.format for o in out.outputs}


def test_failure_returns_declare_log(tmp_path, evtx, monkeypatch):
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(3, None, log_text="boom\n"))
    assert out.status == "failed" and _files(out) == {"hayabusa.log": "text"}
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(raise_timeout=True, log_text="slow\n"), timeout=200)
    assert out.status == "failed" and _files(out) == {"hayabusa.log": "text"}


def test_timeout_with_partial_csv_declares_csv(tmp_path, evtx, monkeypatch):
    class F(_Fake):
        def __call__(self, argv, **kw):
            if argv[1] != "help":
                Path(argv[argv.index("-o") + 1]).write_text("partial", encoding="utf-8")
            return super().__call__(argv, **kw)
    out, _ = _run(tmp_path, evtx, monkeypatch, F(raise_timeout=True), timeout=200)
    assert out.status == "failed" and _files(out) == {"hayabusa.log": "text", "hayabusa.csv": "csv"}


def test_csv_read_failure_declares_log_csv_and_partial_rows(tmp_path, evtx, monkeypatch):
    def bad_rows(path, eid):
        yield {"kind": "detection"}
        raise csv.Error("broken csv")
    monkeypatch.setattr(hb, "csv_to_rows", bad_rows)
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(0, FIXTURE.read_text(encoding="utf-8")))
    assert out.status == "failed" and "broken csv" in out.notes[0]
    assert _files(out) == {"hayabusa.log": "text", "hayabusa.csv": "csv", "rows.jsonl": "jsonl"}


def _av_error(code=225):
    """OSError as Windows raises it when antivirus blocks a file (winerror 225 / 226)."""
    e = OSError(22, "Operation did not complete successfully because the file contains a virus")
    e.winerror = code
    return e


@pytest.mark.parametrize("code", [225, 226])
def test_csv_blocked_by_antivirus_is_the_av_limitation(tmp_path, evtx, monkeypatch, code):
    # benchmark2 B1: Defender quarantined hayabusa.csv; it surfaced as "[Errno 22] Invalid argument"
    from dfir.pipeline.avblock import quarantine_note
    real_open = Path.open

    def blocked(self, *a, **kw):
        if self.name == "hayabusa.csv" and "w" not in (a[0] if a else kw.get("mode", "r")):
            raise _av_error(code)
        return real_open(self, *a, **kw)
    monkeypatch.setattr(Path, "open", blocked)
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(0, FIXTURE.read_text(encoding="utf-8")))
    assert out.status == "failed"
    assert out.notes == [quarantine_note("hayabusa.csv")]
    assert out.blocked == ["hayabusa.csv"]


def test_csv_blocked_after_some_rows_keeps_them_partial(tmp_path, evtx, monkeypatch):
    from dfir.pipeline.avblock import quarantine_note

    def rows_then_blocked(path, eid):
        yield {"kind": "detection"}
        raise _av_error(226)
    monkeypatch.setattr(hb, "csv_to_rows", rows_then_blocked)
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(0, FIXTURE.read_text(encoding="utf-8")))
    assert out.status == "partial" and out.blocked == ["hayabusa.csv"]
    assert quarantine_note("hayabusa.csv") in out.notes
    assert len(out.rows_file.read_text(encoding="utf-8").splitlines()) == 1


# ---- Task 4: reproducible detections

def _rules(tmp_path):
    r = tmp_path / "hbtool" / "rules"
    r.mkdir(parents=True, exist_ok=True)
    (r / "a.yml").write_text("title: a", encoding="utf-8")
    return r


def test_hayabusa_tool_version_includes_rules(tmp_path, evtx, monkeypatch):
    from dfir.deps import rules_fingerprint
    _dummy_exe(tmp_path)
    full = rules_fingerprint(_rules(tmp_path))
    out, _ = _run(tmp_path, evtx, monkeypatch, _Fake(0, FIXTURE.read_text(encoding="utf-8")))
    assert out.tool_version == f"9.9.9 rules:{full[:12]}"
    assert out.artifacts["rules_fingerprint"] == full


def test_version_cached(tmp_path, monkeypatch):
    exe = _dummy_exe(tmp_path)
    hb._tool_version.cache_clear()
    fake = _Fake(0)
    monkeypatch.setattr(hb.subprocess, "run", fake)
    assert hb._tool_version(exe) == "9.9.9" and hb._tool_version(exe) == "9.9.9"
    assert len(fake.calls) == 1
    import os
    st = exe.stat()
    os.utime(exe, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))  # exe replaced -> re-probe
    assert hb._tool_version(exe) == "9.9.9" and len(fake.calls) == 2
