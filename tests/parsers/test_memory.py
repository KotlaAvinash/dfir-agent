"""Task 5: memory_info and per-group volatility steps, plugin row mapping, the memory playbook."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))  # fake_vol for load_backend (and spawned workers)
import fake_vol  # noqa: E402

from dfir.intake.manifest import EvidenceItem  # noqa: E402
from dfir.parsers import memory  # noqa: E402
from dfir.parsers.memory import MemoryInfo, Volatility, short_name, vol_row  # noqa: E402
from dfir.pipeline.base import StepContext, get_parser  # noqa: E402
from dfir.pipeline.playbooks import load_playbook  # noqa: E402
from dfir.settings import DEFAULT_MEMORY_PLUGIN_GROUPS, Settings  # noqa: E402

BACKEND = "fake_vol:run_plugin"


def _settings(**kw) -> Settings:
    return Settings(workers=1, tools={}, volatility_backend=BACKEND, **kw)


def _image(tmp_path: Path, name: str = "ws.mem") -> Path:
    p = tmp_path / "evidence" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"\x00" * 4096)
    return p


def _ctx(tmp_path, step="memory_info", params=None, deps=None, **settings_kw) -> StepContext:
    return StepContext(case_dir=tmp_path, work_dir=tmp_path / "work" / step,
                       settings=_settings(**settings_kw), params=params or {},
                       dep_artifacts=deps or {})


def _item(path: Path, **kw) -> EvidenceItem:
    return EvidenceItem("E001", path, kind="memory", playbook="memory", **kw)


def _rows(out) -> list[dict]:
    if not out.rows_file or not Path(out.rows_file).exists():
        return []
    return [json.loads(x) for x in Path(out.rows_file).read_text(encoding="utf-8").splitlines()]


def _art(r: dict) -> str:
    return r["artifact"] if r["kind"] == "event" else r["event"]["artifact"]


# --- brief tests: pure row mapping ---

def test_short_name():
    assert short_name("windows.pslist.PsList") == "pslist"
    assert short_name("windows.malware.malfind.Malfind") == "malfind"
    assert short_name("windows.registry.userassist.UserAssist") == "userassist"


def test_vol_row_pslist_parent_and_ts():
    values = {"PID": 4321, "PPID": 600, "ImageFileName": "evil.exe",
              "CreateTime": datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
              "Offset(V)": 0xFFFF8000}
    r = vol_row("windows.pslist.PsList", values, "E001", "WS-TEST01", 0,
                names={600: ("services.exe", datetime(2026, 1, 2, 3, 2, 5, tzinfo=timezone.utc))})
    assert r["kind"] == "event"
    assert r["artifact"] == r["event_type"] == "memory.pslist"
    assert r["pid"] == 4321
    assert r["process"] == "evil.exe"
    assert r["parent_process"] == "services.exe"
    assert r["ts_utc"] == "2026-01-02T03:04:05+00:00"
    assert r["ts_source_tz"] == "UTC"
    assert r["raw_ref"] == "E001:memory.pslist:0xffff8000#0"
    assert r["host"] == "WS-TEST01"
    assert r["extra"]["CreateTime"] == "2026-01-02T03:04:05+00:00"
    assert "depth" not in r["extra"]
    assert r["message"].startswith("pslist: ")
    assert "ImageFileName=evil.exe" in r["message"]
    json.dumps(r)  # JSON-safe


def test_vol_row_netscan():
    values = {"Offset": 0xE0001000, "Proto": "TCPv4", "LocalAddr": "10.0.0.5",
              "LocalPort": 49712, "ForeignAddr": "192.0.2.10", "ForeignPort": 443,
              "State": "ESTABLISHED", "PID": 4321, "Owner": "evil.exe",
              "Created": datetime(2026, 1, 2, 3, 31, 5, tzinfo=timezone.utc)}
    r = vol_row("windows.netscan.NetScan", values, "E001", "h", 3)
    assert r["src_ip"] == "10.0.0.5"
    assert r["dst_ip"] == "192.0.2.10"
    assert r["action"] == "ESTABLISHED"
    assert r["process"] == "evil.exe"
    assert r["pid"] == 4321
    assert r["ts_utc"] == "2026-01-02T03:31:05+00:00"
    assert r["raw_ref"] == "E001:memory.netscan:0xe0001000#3"


def test_vol_row_malfind_is_detection():
    values = {"PID": 4321, "Process": "evil.exe", "Start VPN": 0x1E0000, "End VPN": 0x1E0FFF,
              "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 1,
              "PrivateMemory": 1, "File output": "Disabled", "Notes": None,
              "Hexdump": "4d 5a 90 00", "Disasm": "0x1e0000:\tdec\tebp"}
    r = vol_row("windows.malware.malfind.Malfind", values, "E001", "h", 0)
    assert r["kind"] == "detection"
    assert r["rule_id"] == "memory.malfind"
    assert r["rule_name"] == "Injected code candidate (malfind)"
    assert r["severity"] == "high"
    assert r["mitre"] == ["T1055"]
    ev = r["event"]
    assert ev["artifact"] == "memory.malfind"
    assert ev["pid"] == 4321 and ev["process"] == "evil.exe"
    assert ev["action"] == "PAGE_EXECUTE_READWRITE"
    assert "kind" not in ev
    shell = vol_row("windows.malware.malfind.Malfind", {**values, "Hexdump": "fc 48 83 e4"},
                    "E001", "h", 1)
    assert shell["severity"] == "medium"


def test_vol_row_fallback_unknown_plugin():
    r = vol_row("windows.foo.Foo", {"PID": 7, "Process": "x.exe", "Path": r"C:\x\y.dll",
                                     "When": datetime(2026, 1, 2, tzinfo=timezone.utc)},
                "E001", "h", 5, depth=2)
    assert r["kind"] == "event"
    assert r["artifact"] == r["event_type"] == "memory.foo"
    assert r["object_path"] == r"C:\x\y.dll"
    assert r["pid"] == 7 and r["process"] == "x.exe"
    assert r["ts_utc"] == "2026-01-02T00:00:00+00:00"
    assert r["extra"]["depth"] == 2
    assert r["raw_ref"] == "E001:memory.foo:#5"


# --- extra row mapping coverage ---

def test_vol_row_other_mappings():
    cmd = vol_row("windows.cmdline.CmdLine", {"PID": 1, "Process": "a.exe", "Args": "a.exe -x"},
                  "E001", "h", 0)
    assert cmd["process"] == "a.exe" and "Args=a.exe -x" in cmd["message"]
    svc = vol_row("windows.svcscan.SvcScan", fake_vol.ROWS["windows.svcscan.SvcScan"][0][1],
                  "E001", "h", 0)
    assert svc["object_path"] == r"C:\ProgramData\upd\evil.exe"
    assert svc["action"] == "SERVICE_RUNNING" and svc["process"] is None
    for part in ("Name=updsvc", "Display=Update Service", "Start=SERVICE_AUTO_START"):
        assert part in svc["message"]
    hl = vol_row("windows.registry.hivelist.HiveList",
                 fake_vol.ROWS["windows.registry.hivelist.HiveList"][0][1], "E001", "h", 0)
    assert hl["object_path"] == r"\REGISTRY\MACHINE\SYSTEM" and hl["pid"] is None
    ua = vol_row("windows.registry.userassist.UserAssist",
                 fake_vol.ROWS["windows.registry.userassist.UserAssist"][0][1], "E001", "h", 0)
    assert ua["object_path"] == r"C:\ProgramData\upd\evil.exe"
    assert ua["ts_utc"] == "2026-01-02T03:29:05+00:00"
    assert ua["raw_ref"].startswith("E001:memory.userassist:0xffffa00000002000#")
    h = vol_row("windows.handles.Handles", fake_vol.ROWS["windows.handles.Handles"][0][1],
                "E001", "h", 0)
    assert h["action"] == "File" and h["object_path"].endswith("config.dat")
    dll = vol_row("windows.dlllist.DllList", fake_vol.ROWS["windows.dlllist.DllList"][1][1],
                  "E001", "h", 0)
    assert dll["object_path"].endswith("ntdll.dll") and dll["ts_utc"] == "2026-01-02T03:30:05+00:00"
    tree = vol_row("windows.pstree.PsTree", fake_vol.ROWS["windows.pstree.PsTree"][3][1],
                   "E001", "h", 0, depth=3, names={600: ("services.exe", fake_vol._t(2))})
    assert tree["object_path"] == r"C:\ProgramData\upd\evil.exe"
    assert tree["parent_process"] == "services.exe" and tree["extra"]["depth"] == 3


def test_vol_row_message_has_at_most_eight_fields():
    values = {f"K{i}": i for i in range(12)}
    r = vol_row("windows.foo.Foo", values, "E001", "h", 0)
    assert r["message"].count("=") == 8


# --- final review fixes ---

def _t(minute: int) -> datetime:
    return datetime(2026, 1, 2, 3, minute, 5, tzinfo=timezone.utc)


def test_parent_process_guards_against_pid_reuse():
    child = {"PID": 4321, "PPID": 600, "ImageFileName": "child.exe", "CreateTime": _t(10)}
    # PID 600 was reused: the process remembered under it was created after the child
    reused = vol_row("windows.psscan.PsScan", child, "E001", "h", 0,
                     names={600: ("unrelated.exe", _t(20))})
    assert reused["parent_process"] is None
    assert reused["extra"]["PPID"] == 600
    # the real parent, created before the child
    normal = vol_row("windows.psscan.PsScan", child, "E001", "h", 0,
                     names={600: ("services.exe", _t(2))})
    assert normal["parent_process"] == "services.exe"
    same = vol_row("windows.pslist.PsList", child, "E001", "h", 0,
                   names={600: ("services.exe", _t(10))})
    assert same["parent_process"] == "services.exe"
    # unknown creation time on either side: no parent claimed
    assert vol_row("windows.pslist.PsList", child, "E001", "h", 0,
                   names={600: ("services.exe", None)})["parent_process"] is None
    no_ct = {k: v for k, v in child.items() if k != "CreateTime"}
    assert vol_row("windows.pslist.PsList", no_ct, "E001", "h", 0,
                   names={600: ("services.exe", _t(2))})["parent_process"] is None


def test_remember_keeps_name_and_create_time():
    names: dict = {}
    memory._remember(names, {"PID": 7, "Process": "a.exe"})  # cmdline: no CreateTime
    assert names[7] == ("a.exe", None)
    memory._remember(names, {"PID": 7, "ImageFileName": "a.exe", "CreateTime": _t(1)})
    assert names[7] == ("a.exe", _t(1))
    memory._remember(names, {"PID": 7, "ImageFileName": "b.exe", "CreateTime": _t(9)})
    assert names[7] == ("a.exe", _t(1))  # first process seen with the PID is kept


def test_volatility_psscan_reused_pid_gets_no_parent(tmp_path, monkeypatch):
    rows = {"windows.psscan.PsScan": [
        (0, {"PID": 600, "PPID": 4, "ImageFileName": "newer.exe", "CreateTime": _t(40)}),
        (0, {"PID": 4321, "PPID": 600, "ImageFileName": "old.exe", "CreateTime": _t(10)}),
        (0, {"PID": 4400, "PPID": 600, "ImageFileName": "kid.exe", "CreateTime": _t(45)}),
    ]}
    monkeypatch.setitem(fake_vol.ROWS, "windows.psscan.PsScan", rows["windows.psscan.PsScan"])
    ctx = _ctx(tmp_path, step="volatility_psscan", params={"plugins": ["windows.psscan.PsScan"]},
               deps={"memory_info": {"host": "WS-TEST01"}})
    out = Volatility().run(_item(_image(tmp_path)), ctx)
    assert out.status == "done", out.notes
    by_pid = {r["pid"]: r for r in _rows(out)}
    assert by_pid[4321]["parent_process"] is None
    assert by_pid[4400]["parent_process"] == "newer.exe"


def test_malfind_raw_ref_has_region_start():
    r = vol_row("windows.malware.malfind.Malfind",
                {"PID": 1, "Process": "x.exe", "Start VPN": 0x1E0000, "End VPN": 0x1E0FFF,
                 "Hexdump": "00"}, "E001", "h", 2)
    assert r["event"]["raw_ref"] == "E001:memory.malfind:0x1e0000#2"


def test_netscan_listening_socket_has_no_dst_ip():
    base = {"Offset": 0xE0001000, "Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 445,
            "ForeignPort": 0, "State": "LISTENING", "PID": 4, "Owner": "System"}
    for foreign in ("*", "0.0.0.0", "::", ""):
        r = vol_row("windows.netscan.NetScan", {**base, "ForeignAddr": foreign}, "E001", "h", 0)
        assert r["dst_ip"] is None, foreign
        assert r["extra"]["ForeignAddr"] == foreign
    r = vol_row("windows.netscan.NetScan", {**base, "ForeignAddr": "192.0.2.10"}, "E001", "h", 0)
    assert r["dst_ip"] == "192.0.2.10"


# --- brief tests: memory_info ---

def test_memory_info_sets_host(tmp_path):
    fake_vol.CLOSED_EARLY.clear()
    out = MemoryInfo().run(_item(_image(tmp_path)), _ctx(tmp_path))
    assert out.status == "done", out.notes
    assert out.artifacts["host"] == "WS-TEST01"
    assert out.artifacts["os"] == "windows"
    assert out.artifacts["build"] == "10.0"
    rows = _rows(out)
    assert len(rows) == 1 and rows[0]["artifact"] == "memory.info"
    info = rows[0]
    assert info["host"] == "WS-TEST01"
    assert info["extra"]["NtMajorVersion"] == "10"
    assert info["ts_utc"] == "2026-01-02T04:00:00+00:00"
    # the envars stream stops at the first COMPUTERNAME
    assert ("ws.mem", "windows.envars.Envars") in fake_vol.CLOSED_EARLY
    files = {Path(o.path).name: o for o in out.outputs}
    assert files["rows.jsonl"].format == "jsonl" and files["rows.jsonl"].rows == 1
    assert "volatility_framework.log" in files


def test_memory_info_symbols_missing_is_limitation(tmp_path):
    out = MemoryInfo().run(_item(_image(tmp_path, "nosymbols.mem")), _ctx(tmp_path))
    assert out.status == "failed"
    assert any("symbol pack" in n and "volatility_symbols_dir" in n for n in out.notes), out.notes
    assert any("the Microsoft symbol server could not be reached" in n for n in out.notes)
    assert out.artifacts.get("host") is None


# --- extra memory_info coverage ---

def test_memory_info_symbols_offline_with_dir(tmp_path):
    sym = tmp_path / "symbols"
    out = MemoryInfo().run(_item(_image(tmp_path, "nosymbols.mem")),
                           _ctx(tmp_path, volatility_offline=True, volatility_symbols_dir=sym))
    assert out.status == "failed"
    note = " ".join(out.notes)
    assert "offline mode is on" in note and str(sym) in note


def test_memory_info_no_kernel_and_missing_backend(tmp_path):
    out = MemoryInfo().run(_item(_image(tmp_path, "nokernel.mem")), _ctx(tmp_path))
    assert out.status == "failed"
    assert any("no Windows kernel found in this memory image" in n for n in out.notes)
    ctx = _ctx(tmp_path, step="mi2")
    ctx.settings.volatility_backend = "no_such_module:run_plugin"
    out = MemoryInfo().run(_item(_image(tmp_path)), ctx)
    assert out.status == "failed"
    assert any(n.startswith("volatility3 is not available (") and "dfir doctor --fix" in n
               for n in out.notes), out.notes


def test_memory_info_no_hostname_note(tmp_path):
    out = MemoryInfo().run(_item(_image(tmp_path, "nohost.mem"), label="M001_ram"), _ctx(tmp_path))
    assert out.status == "done"
    assert out.artifacts["host"] is None
    assert "hostname not found in memory" in out.notes
    rows = _rows(out)
    assert len(rows) == 1 and rows[0]["host"] == "M001_ram"  # host fallback, as for plugin rows


def test_memory_info_row_on_disk_before_envars(tmp_path, monkeypatch):
    """The info row is written and flushed before the envars stream starts, so a stall there
    (killed at the step timeout; the runner keeps complete lines) still loads it."""
    ctx = _ctx(tmp_path)
    rows_file = ctx.work_dir / "rows.jsonl"
    seen: list[list[tuple[str, str]]] = []

    def backend(image, plugin, **kw):
        if plugin != memory.ENVARS_PLUGIN:
            yield from fake_vol.run_plugin(image, plugin, **kw)
            return
        for depth, row in fake_vol.run_plugin(image, plugin, **kw):
            text = rows_file.read_text(encoding="utf-8") if rows_file.exists() else ""
            seen.append([(r["artifact"], r["host"])
                         for r in map(json.loads, text.splitlines())])
            yield depth, row

    monkeypatch.setattr(memory, "load_backend", lambda spec: backend)
    out = MemoryInfo().run(_item(_image(tmp_path)), ctx)
    assert seen, "envars was not streamed"
    assert all(s == [("memory.info", "E001")] for s in seen), seen
    assert out.status == "done" and out.artifacts["host"] == "WS-TEST01"
    rows = _rows(out)
    assert [(r["artifact"], r["host"]) for r in rows] == [("memory.info", "WS-TEST01")]


def test_memory_info_envars_crash_keeps_info_row(tmp_path, monkeypatch):
    def backend(image, plugin, **kw):
        if plugin == memory.ENVARS_PLUGIN:
            raise RuntimeError("synthetic envars crash")
        yield from fake_vol.run_plugin(image, plugin, **kw)

    monkeypatch.setattr(memory, "load_backend", lambda spec: backend)
    out = MemoryInfo().run(_item(_image(tmp_path)), _ctx(tmp_path))
    assert out.status == "done"
    assert out.artifacts["host"] is None
    assert any("synthetic envars crash" in n for n in out.notes)
    assert [r["artifact"] for r in _rows(out)] == ["memory.info"]


def test_memory_info_envars_give_up_after_deadline(tmp_path, monkeypatch):
    monkeypatch.setattr(memory, "ENVARS_MAX_S", 0.0)
    out = MemoryInfo().run(_item(_image(tmp_path)), _ctx(tmp_path))
    assert out.status == "done"
    assert out.artifacts["host"] is None
    assert any("hostname not found in memory" in n for n in out.notes)


def test_memory_info_real_backend_junk_is_no_kernel(tmp_path, monkeypatch):
    """The real Volatility backend end to end on a junk image: a limitation, not a traceback."""
    import random

    import volatility3.symbols
    from volatility3.framework import constants

    monkeypatch.setattr(volatility3.symbols, "__path__", list(volatility3.symbols.__path__))
    monkeypatch.setattr(constants, "OFFLINE", constants.OFFLINE)
    (tmp_path / "cache").mkdir()
    monkeypatch.setattr(constants, "CACHE_PATH", str(tmp_path / "cache"))
    img = _image(tmp_path, "junk.mem")
    img.write_bytes(random.Random(5).randbytes(1024 * 1024))
    ctx = StepContext(case_dir=tmp_path, work_dir=tmp_path / "work" / "mi",
                      settings=Settings(workers=1, tools={}, volatility_offline=True))
    out = MemoryInfo().run(_item(img), ctx)
    assert out.status == "failed"
    assert out.notes == [memory.NO_KERNEL_LIMITATION]
    assert (ctx.work_dir / "volatility.log").read_text(encoding="utf-8").startswith(
        "plugin=windows.info.Info rows=0 status=failed reason=no_kernel")


def test_memory_info_never_raises(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("synthetic backend crash")
    monkeypatch.setattr(memory, "load_backend", lambda spec: boom)
    out = MemoryInfo().run(_item(_image(tmp_path)), _ctx(tmp_path))
    assert out.status == "failed"
    assert any("synthetic backend crash" in n for n in out.notes)


# --- brief tests: volatility group step ---

def test_volatility_group_rows_and_log(tmp_path):
    params = {"group": "processes", "plugins": ["windows.pslist.PsList", "windows.pstree.PsTree"]}
    ctx = _ctx(tmp_path, step="volatility_processes", params=params,
               deps={"memory_info": {"host": "WS-TEST01", "os": "windows"}})
    out = Volatility().run(_item(_image(tmp_path)), ctx)
    assert out.status == "done", out.notes
    rows = _rows(out)
    arts = [_art(r) for r in rows]
    assert arts.count("memory.pslist") == 4 and arts.count("memory.pstree") == 4
    assert all(r["host"] == "WS-TEST01" for r in rows)
    evil = [r for r in rows if r["artifact"] == "memory.pslist" and r["pid"] == 4321][0]
    assert evil["parent_process"] == "services.exe"
    assert evil["source_file"] == "ws.mem"
    log = (ctx.work_dir / "volatility.log").read_text(encoding="utf-8").splitlines()
    assert len(log) == 2
    assert log[0] == "plugin=windows.pslist.PsList rows=4 status=ok reason=-"
    assert log[1].startswith("plugin=windows.pstree.PsTree rows=4 status=ok")
    files = {Path(o.path).name: o for o in out.outputs}
    assert files["rows.jsonl"].format == "jsonl" and files["rows.jsonl"].rows == 8
    assert "volatility.log" in files and "volatility_framework.log" in files
    assert (ctx.work_dir / "volatility_framework.log").read_text(encoding="utf-8").count(
        "fake volatility") == 2
    assert out.tool == "volatility3"
    assert out.log_file == ctx.work_dir / "volatility.log"


def test_volatility_one_plugin_fails_partial(tmp_path):
    params = {"group": "processes", "plugins": ["windows.pslist.PsList", "windows.pstree.PsTree"]}
    ctx = _ctx(tmp_path, step="volatility_processes", params=params)
    out = Volatility().run(_item(_image(tmp_path, "halfbad.mem")), ctx)
    assert out.status == "partial", out.notes
    arts = [_art(r) for r in _rows(out)]
    assert arts.count("memory.pslist") == 4 and arts.count("memory.pstree") == 1
    assert any("windows.pstree.PsTree" in n for n in out.notes), out.notes
    log = (ctx.work_dir / "volatility.log").read_text(encoding="utf-8").splitlines()
    assert log[1].startswith("plugin=windows.pstree.PsTree rows=1 status=failed reason=plugin")


# --- benchmark2 B4: svcscan repeats the same _SERVICE_RECORD many times ---

def _svc(offset, name, pid=None, state="SERVICE_STOPPED", binary=None, start="SERVICE_DEMAND_START"):
    return (0, {"Offset": offset, "Order": 7, "PID": pid, "Start": start, "State": state,
                "Type": "SERVICE_WIN32_OWN_PROCESS", "Name": name, "Display": name.upper(),
                "Binary": binary, "Binary (Registry)": None, "Dll": None})


def test_svcscan_duplicates_are_dropped_and_counted(tmp_path, monkeypatch):
    # Volatility 3's svcscan walks the service list again from every header its scan finds; its
    # "seen" check never matches a record holding absent values (renderers.NotApplicableValue
    # has no __eq__), so each service comes back once per header (43,221 rows for ~650 services)
    a, b = _svc(0x1000, "alpha"), _svc(0x2000, "bravo", pid=600, state="SERVICE_RUNNING",
                                         binary=r"C:\Windows\system32\svchost.exe -k x")
    b_copy = _svc(0x2800, "bravo", pid=600, state="SERVICE_RUNNING",
                  binary=r"C:\Windows\system32\svchost.exe -k x")  # same service, second structure
    other = _svc(0x3000, "bravo", pid=600, state="SERVICE_RUNNING",
                 binary=r"C:\Windows\system32\svchost.exe -k x", start="SERVICE_AUTO_START")
    monkeypatch.setitem(fake_vol.ROWS, "windows.svcscan.SvcScan",
                        [a, b, a, b, b_copy, a, b, other, a])
    ctx = _ctx(tmp_path, step="volatility_services", params={"plugins": ["windows.svcscan.SvcScan"]})
    out = Volatility().run(_item(_image(tmp_path)), ctx)
    assert out.status == "done", out.notes
    rows = _rows(out)
    # first-seen order kept; a record that differs in anything but its offset is its own row
    assert [(r["extra"]["Name"], r["extra"]["Start"]) for r in rows] == [
        ("alpha", "SERVICE_DEMAND_START"), ("bravo", "SERVICE_DEMAND_START"),
        ("bravo", "SERVICE_AUTO_START")]
    alpha, bravo, auto = rows
    assert alpha["extra"]["duplicates"] == 3 and "duplicate_offsets" not in alpha["extra"]
    assert bravo["extra"]["duplicates"] == 3 and bravo["extra"]["duplicate_offsets"] == ["0x2800"]
    assert "duplicates" not in auto["extra"]
    assert bravo["extra"]["Offset"] == 0x2000 and bravo["raw_ref"].startswith("E001:memory.svcscan:0x2000#")
    assert "windows.svcscan.SvcScan: 6 duplicate record(s) dropped" in " ".join(out.notes)
    log = (ctx.work_dir / "volatility.log").read_text(encoding="utf-8")
    assert "plugin=windows.svcscan.SvcScan rows=3 status=ok" in log
    assert {o.file: o.rows for o in out.outputs}["rows.jsonl"] == 3


def test_other_plugins_are_not_deduplicated(tmp_path, monkeypatch):
    rows = [(0, {"PID": 7, "Process": "a.exe", "Args": "a.exe"})] * 2
    monkeypatch.setitem(fake_vol.ROWS, "windows.cmdline.CmdLine", rows)
    out = Volatility().run(_item(_image(tmp_path)),
                           _ctx(tmp_path, step="vc", params={"plugins": ["windows.cmdline.CmdLine"]}))
    assert len(_rows(out)) == 2 and not any("duplicate" in n for n in out.notes)


# --- extra volatility step coverage ---

def test_volatility_host_fallbacks(tmp_path):
    params = {"plugins": ["windows.cmdline.CmdLine"]}
    out = Volatility().run(_item(_image(tmp_path), label="LAPTOP-7"),
                           _ctx(tmp_path, step="v1", params=params))
    assert {r["host"] for r in _rows(out)} == {"LAPTOP-7"}
    out = Volatility().run(_item(_image(tmp_path)), _ctx(tmp_path, step="v2", params=params))
    assert {r["host"] for r in _rows(out)} == {"E001"}


def test_volatility_malfind_rows_are_detections(tmp_path):
    params = {"group": "malfind", "plugins": ["windows.malware.malfind.Malfind"]}
    out = Volatility().run(_item(_image(tmp_path)), _ctx(tmp_path, step="vm", params=params))
    rows = _rows(out)
    assert [r["kind"] for r in rows] == ["detection", "detection"]
    assert [r["severity"] for r in rows] == ["high", "medium"]
    assert all(r["event"]["host"] == "E001" for r in rows)


def test_volatility_without_params_runs_every_configured_plugin(tmp_path):
    fake_vol.CALLS.clear()
    out = Volatility().run(_item(_image(tmp_path)), _ctx(tmp_path, step="vall"))
    expected = list(dict.fromkeys(p for g in DEFAULT_MEMORY_PLUGIN_GROUPS.values() for p in g))
    assert [p for _n, p in fake_vol.CALLS] == expected
    assert out.status == "done", out.notes
    assert {_art(r) for r in _rows(out)} >= {"memory.pslist", "memory.netscan", "memory.malfind",
                                             "memory.userassist", "memory.hivelist"}


def test_volatility_no_symbols_is_limitation(tmp_path):
    params = {"plugins": ["windows.pslist.PsList", "windows.pstree.PsTree"]}
    out = Volatility().run(_item(_image(tmp_path, "nosymbols.mem")),
                           _ctx(tmp_path, step="vs", params=params))
    assert out.status == "failed"
    assert any("symbol pack" in n for n in out.notes)
    assert sum("symbol pack" in n for n in out.notes) == 1  # said once, not per plugin


def test_volatility_unknown_plugin_and_clean_empty(tmp_path):
    params = {"plugins": ["windows.pslist.PsList", "windows.nope.Nope"]}
    out = Volatility().run(_item(_image(tmp_path)), _ctx(tmp_path, step="vu", params=params))
    assert out.status == "partial"
    assert any("windows.nope.Nope" in n for n in out.notes)
    fake_vol.ROWS["windows.empty.Empty"] = []
    try:
        out = Volatility().run(_item(_image(tmp_path)),
                               _ctx(tmp_path, step="ve", params={"plugins": ["windows.empty.Empty"]}))
    finally:
        del fake_vol.ROWS["windows.empty.Empty"]
    assert out.status == "done"
    assert any(n.startswith("no data") for n in out.notes)


def test_volatility_describe(tmp_path):
    params = {"plugins": ["windows.pslist.PsList", "windows.pstree.PsTree"]}
    d = Volatility().describe(_item(_image(tmp_path)), _ctx(tmp_path, step="vd", params=params))
    assert d["tool"] == "volatility3"
    assert "plugins=windows.pslist.PsList,windows.pstree.PsTree" in d["command"]


def test_parsers_registered():
    import dfir.parsers  # noqa: F401

    assert isinstance(get_parser("memory_info"), MemoryInfo)
    assert isinstance(get_parser("volatility"), Volatility)


# --- brief test: playbook ---

def test_playbook_memory_expands_groups():
    pb = load_playbook("memory")
    ids = [s.id for s in pb.steps]
    groups = list(DEFAULT_MEMORY_PLUGIN_GROUPS)
    assert ids == ["hash", "memory_info"] + [f"volatility_{g}" for g in groups]
    by_id = {s.id: s for s in pb.steps}
    assert by_id["hash"].timeout_s is None and by_id["hash"].needs == []
    assert by_id["memory_info"].needs == [] and by_id["memory_info"].parser == "memory_info"
    for g in groups:
        st = by_id[f"volatility_{g}"]
        assert st.parser == "volatility"
        assert st.needs == ["memory_info"]
        assert st.params == {"group": g, "plugins": DEFAULT_MEMORY_PLUGIN_GROUPS[g]}
    assert pb.expanded == {"volatility": [f"volatility_{g}" for g in groups]}


@pytest.mark.parametrize("hexdump,sev", [("4d 5a 90", "high"), ("4D5A9000", "high"),
                                         ("b'MZ\\x90\\x00'", "high"), ("00 00", "medium"),
                                         (None, "medium")])
def test_malfind_mz_formats(hexdump, sev):
    r = vol_row("windows.malware.malfind.Malfind", {"PID": 1, "Hexdump": hexdump}, "E001", "h", 0)
    assert r["severity"] == sev
