"""Console server: tool data in steps, coverage, timeline filters and facets, detections, open-in,
answering questions, analysis / processing status and consistent counts (Task 10, A1-A7).

Synthetic data only: no real evidence, no real tools, no credential-shaped values."""
from __future__ import annotations

import http.client
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from dfir.activity import ActivityLog, describe_file
from dfir.console import coverage as coverage_mod
from dfir.console import db, derive, openin
from dfir.console.api import Api, Request
from dfir.console.runs import RunManager
from dfir.console.server import ConsoleServer
from dfir.store.artifacts import write_index_part
from dfir.store.schema import open_store

from .conftest import make_case

RUN = "20261207T100000Z"
TOKEN = "t" * 12  # synthetic console token for tests


def _settings(tmp_path: Path, **kw) -> SimpleNamespace:
    engines = {"sru": "dissect"}
    engines.update(kw.pop("artifact_engine", {}))
    from dfir.eztools.catalog import DEFAULT_ARTIFACT_ENGINE
    return SimpleNamespace(artifact_engine={**DEFAULT_ARTIFACT_ENGINE, **engines},
                           dissect_plugin_groups=kw.pop("groups", {"fast": ["prefetch", "evtx"],
                                                                   "misc": ["nosuchplugin"]}),
                           tools_dir=tmp_path / "tools dir", user_tools_dir=None, **kw)


def _manifest(case_dir: Path, items: list[dict]) -> None:
    base = {"segments": [], "kind": "ewf", "encrypted": False, "size": 1, "mtime_ns": 0, "sha256": None,
            "md5": None, "playbook": "windows_disk", "status": "pending", "notes": [], "label": None,
            "host": None, "os": None, "filesystems": [], "probed": False}
    out = [{**base, "path": f"/synthetic/{i['evidence_id']}", **i} for i in items]
    (case_dir / "_system").mkdir(parents=True, exist_ok=True)
    (case_dir / "_system" / "manifest.json").write_text(json.dumps({"items": out}), encoding="utf-8")


def _step(log: ActivityLog, case_dir: Path, eid: str, action: str, status: str, *, rows=0, notes=(),
          outputs=(), tool=None):
    act = log.start("examination", "step_started", f"tool:{action}", action, evidence_id=eid)
    outs = [describe_file(p, "csv") for p in outputs]
    tlog = log.tool_log_path(eid, action)
    tlog.write_text(f"{action} log\n", encoding="utf-8")
    outs.append(describe_file(tlog, "text"))
    act.finish(status, tool=tool or action, outputs=outs,
               error=None if status in ("done", "partial") else "; ".join(notes) or "failed",
               details={"rows_loaded": rows, "notes": list(notes), "timeout_s": 600})


def _tool_case(root: Path) -> Path:
    """A finished run on one disk image E001 (label HOST1): EZ, yara, dissect group and an extraction index."""
    case_dir = root / "case t"
    case_dir.mkdir(parents=True, exist_ok=True)
    case_dir = case_dir.resolve()
    (case_dir / "case.json").write_text(json.dumps({"layout": 2, "case": "case t"}), encoding="utf-8")
    _manifest(case_dir, [{"evidence_id": "E001", "label": "HOST1"}])
    idx = case_dir / "02_extracted" / "HOST1" / "_index.csv"
    rows = [
        ("C:/Windows/Prefetch/A.EXE-1.pf", "done"),
        ("C:/Windows/Prefetch/B.EXE-2.pf", "done"),
        ("C:/Windows/System32/config/SYSTEM", "done"),
        ("C:/Windows/System32/sru/SRUDB.dat", "done"),
        ("C:/Windows/System32/winevt/Logs/Security.evtx", "done"),
        ("C:/Users/u/Desktop/other.evtx", "done"),
        ("C:/Windows/Prefetch/C.EXE-3.pf", "failed"),
    ]
    write_index_part(idx, [{"path_in_image": p, "extracted_path": "", "status": s, "sha256": "", "step": "x"}
                           for p, s in rows])
    raw = case_dir / "03_parsed" / "HOST1" / "ez" / "PECmd"
    raw.mkdir(parents=True)
    (raw / "pecmd.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    (raw / "pecmd_Timeline.csv").write_text("a\n1\n", encoding="utf-8")

    log = ActivityLog(case_dir, RUN)
    log.event("system", "run_started", "system:cli", "run")
    ph = log.start("identification", "phase_started", "system:cli", "identification")
    log.event("identification", "step_finished", "system:intake", "identify", evidence_id="E001",
              details={"status": "pending", "notes": []})
    ph.finish("done")
    ex = log.start("examination", "phase_started", "system:cli", "examination")
    _step(log, case_dir, "E001", "ez_pecmd", "done", rows=7, tool="PECmd",
          outputs=[raw / "pecmd.csv", raw / "pecmd_Timeline.csv"])
    _step(log, case_dir, "E001", "ez_appcompatcacheparser", "failed", notes=["AppCompatCacheParser exited 1"])
    _step(log, case_dir, "E001", "ez_evtxecmd", "done", rows=0)
    _step(log, case_dir, "E001", "yara_scan", "done", rows=2, tool="yara-python")
    _step(log, case_dir, "E001", "dissect_fast", "done", rows=4, tool="dissect.target")
    _step(log, case_dir, "E001", "dissect_misc", "done", rows=0, tool="dissect.target")
    ex.finish("done")
    log.event("system", "run_finished", "system:cli", "run", status="done")
    return case_dir


def _api(root: Path, tmp_path: Path, settings=None, launcher=None) -> Api:
    a = Api(root, RunManager(holder=lambda d: None, runtime_dir=tmp_path / "rt"),
            settings=settings if settings is not None else _settings(tmp_path))
    if launcher is not None:
        a.launcher = launcher
    return a


def call(api, method, path, query=None, body=b""):
    return api.handle(Request(method, path, query or {}, {}, body))


# -- steps ------------------------------------------------------------------------------------

def test_steps_carry_family_tool_and_raw_files(case_root, tmp_path):
    case_dir = _tool_case(case_root)
    api = _api(case_root, tmp_path)
    steps = call(api, "GET", "/api/cases/case%20t/steps").body
    by = {s["action"]: s for s in steps}
    pe = by["ez_pecmd"]
    assert pe["family"] == "execution" and pe["tool_name"] == "PECmd"
    assert pe["raw_files"] == ["03_parsed/HOST1/ez/PECmd/pecmd.csv", "03_parsed/HOST1/ez/PECmd/pecmd_Timeline.csv"]
    tool_log = ActivityLog(case_dir, RUN).tool_log_path("E001", "ez_pecmd")
    assert pe["log"] == tool_log.relative_to(case_dir).as_posix()
    assert pe["log"].startswith("logs/3-examination/tools/") and (case_dir / pe["log"]).is_file()
    assert pe["log"] == pe["log_path"]
    assert pe["tool"] == "PECmd" and pe["rows"] == 7  # existing keys keep their names
    assert by["yara_scan"]["family"] == "malware"
    assert by["dissect_fast"]["family"] == "execution"  # the first plugin (prefetch) -> its key's family
    assert by["dissect_fast"]["tool_name"] is None
    assert by["dissect_misc"]["family"] is None  # no key covers the plugin
    assert by["ez_evtxecmd"]["family"] == "eventlogs"
    assert by["ez_evtxecmd"]["raw_files"] == []
    assert (case_dir / pe["raw_files"][0]).is_file()


def test_step_family_for_registry_tool_step(tmp_path):
    s = _settings(tmp_path)
    fam, name = derive.step_meta("tool_capa", s)
    assert (fam, name) == ("malware", "capa")
    assert derive.step_meta("tool_nosuch", s) == (None, None)
    assert derive.step_meta("hayabusa", s) == (None, None)


# -- coverage ---------------------------------------------------------------------------------

def test_coverage_states(case_root, tmp_path):
    _tool_case(case_root)
    api = _api(case_root, tmp_path)
    r = call(api, "GET", "/api/cases/case%20t/coverage")
    assert r.status == 200
    items = r.body["items"]
    assert [i["evidence_id"] for i in items] == ["E001"] and items[0]["label"] == "HOST1"
    arts = {a["key"]: a for a in items[0]["artifacts"]}
    keys = {"key", "family", "tool", "engine", "found", "parsed_rows", "step_id", "step_status", "state"}
    assert all(set(a) == keys for a in arts.values())
    pf = arts["prefetch"]
    assert pf["state"] == "parsed" and pf["found"] == 2 and pf["parsed_rows"] == 7  # the failed row not counted
    assert pf["tool"] == "PECmd" and pf["engine"] == "ez" and pf["family"] == "execution"
    assert pf["step_id"] == "ez_pecmd" and pf["step_status"] == "done"
    assert arts["shimcache"]["state"] == "failed" and arts["shimcache"]["found"] == 1
    assert arts["amcache"]["state"] == "missing" and arts["amcache"]["found"] == 0
    assert arts["sru"]["state"] == "engine_dissect" and arts["sru"]["engine"] == "dissect"
    assert arts["evtx"]["found"] == 2  # every .evtx file, wherever it lies
    assert arts["evtx"]["state"] == "no_records"
    assert arts["lnk"]["state"] == "missing"
    y = arts["yara"]
    assert y["state"] == "parsed" and y["found"] == 6 and y["step_id"] == "yara_scan" and y["family"] == "malware"
    assert y["parsed_rows"] == 2


def test_coverage_not_parsed_and_no_db(case_root, tmp_path, monkeypatch):
    case_dir = _tool_case(case_root)
    monkeypatch.setattr(db, "connect", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no DB")))
    steps = [s for s in derive.steps(derive.run_records(
        _records(case_dir), RUN), case_dir, False, settings=_settings(tmp_path)) if s["action"] != "ez_pecmd"]
    out = coverage_mod.coverage(case_dir, [{"evidence_id": "E001", "label": "HOST1"}], steps, _settings(tmp_path))
    pf = next(a for a in out["items"][0]["artifacts"] if a["key"] == "prefetch")
    assert pf["state"] == "not_parsed" and pf["step_id"] == "ez_pecmd" and pf["step_status"] is None


def test_coverage_skipped_step_with_input_is_not_parsed(case_root, tmp_path):
    case_dir = _tool_case(case_root)
    steps = derive.steps(derive.run_records(_records(case_dir), RUN), case_dir, False, settings=_settings(tmp_path))
    for s in steps:
        if s["action"] in ("ez_pecmd", "ez_evtxecmd"):
            s["status"], s["rows"] = "skipped", 0
    out = coverage_mod.coverage(case_dir, [{"evidence_id": "E001", "label": "HOST1"}], steps, _settings(tmp_path))
    arts = {a["key"]: a for a in out["items"][0]["artifacts"]}
    assert arts["prefetch"]["found"] == 2 and arts["prefetch"]["step_status"] == "skipped"
    assert arts["prefetch"]["state"] == "not_parsed"
    assert arts["evtx"]["state"] == "not_parsed"


def test_coverage_state_missing_input_and_fallback_engine():
    # a step's rows belong to its other key when this key has no input in the extraction
    done = {"status": "done", "rows": 5, "engine": "ez"}
    assert coverage_mod._state("ez", 0, done) == "missing"
    assert coverage_mod._state("ez", 2, done) == "parsed"
    # the whole step ran as the Dissect fallback: its rows count, and the row shows that engine
    fb = {"status": "partial", "rows": 3, "engine": "dissect-fallback"}
    assert coverage_mod._state("ez", 0, fb) == "parsed"
    row = coverage_mod._row("prefetch", "execution", "PECmd", "ez", 1, "ez_pecmd", fb)
    assert row["engine"] == "dissect-fallback" and row["state"] == "parsed"
    assert coverage_mod._row("prefetch", "execution", "PECmd", "ez", 1, "ez_pecmd", done)["engine"] == "ez"
    assert coverage_mod._row("sru", "execution", "X", "dissect", 1, "s", fb)["engine"] == "dissect"


def test_coverage_counts_match_pathlib_glob(tmp_path):
    """The shared globs module: the coverage regexes find what the EZ steps' pathlib glob finds."""
    from dfir.eztools import catalog
    from dfir.toolreg.globs import expand_braces, input_regexes
    files = ["Windows/Prefetch/A.EXE-1.pf", "Windows/prefetch/b.pf", "Windows/Prefetch/sub/C.pf",
             "Windows/System32/config/SYSTEM", "Windows/System32/config/SOFTWARE", "Users/u/NTUSER.DAT",
             "Users/u/AppData/Local/Microsoft/Windows/UsrClass.dat", "x.lnk", "a/b/c/y.LNK",
             "Users/u/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/1.automaticDestinations-ms",
             "$MFT", "$Extend/$J", "Windows/System32/winevt/Logs/Security.evtx", "other/z.evtx"]
    root = tmp_path / "drive root" / "C"
    for f in files:
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_bytes(b"x")
    for tool in catalog.TOOLS.values():
        if not tool.inputs:
            continue
        by_glob = {p.relative_to(root).as_posix() for g in tool.inputs for pat in expand_braces(g)
                   for p in root.glob(pat) if p.is_file()}
        regs = input_regexes(tool.inputs)
        by_regex = {f for f in files if any(r.match(f) for r in regs)}
        if os.name == "nt":  # pathlib's glob is case-insensitive on Windows, like the regexes
            assert {x.lower() for x in by_glob} == {x.lower() for x in by_regex}, tool.name


def _records(case_dir):
    from dfir.console.index import ActivityIndex
    idx = ActivityIndex(case_dir / "logs" / "activity.jsonl")
    idx.refresh()
    return idx.records()


# -- timeline ---------------------------------------------------------------------------------

def _timeline_db(case_dir: Path) -> None:
    con = open_store(case_dir / "_system" / "case.duckdb")
    try:
        rows = [
            (1, "2026-12-02 10:00:00", "prefetch", "ez_pecmd", "execution", "run A"),
            (2, "2026-12-02 10:01:00", "evtx", "ez_evtxecmd", "eventlogs", "logon"),
            (3, None, "registry", "ez_recmd", "persistence", "no time"),
            (4, "2026-12-02 10:02:00", "yara", "yara_scan", "malware", "rule hit"),
        ]
        for r in rows:
            con.execute("INSERT INTO events(id, ts_utc, artifact, parser, family, message, evidence_id, object_path) "
                        "VALUES (?,?,?,?,?,?,'E001',?)", [*r, f"C:/obj{r[0]}"])
        con.execute("INSERT INTO detections(id, rule_id, rule_name, severity, mitre, event_ids, evidence_id, parser) "
                    "VALUES (1,'y1','Synthetic_Rule','high',['T1059'],[4],'E001','yara_scan')")
        con.execute("INSERT INTO detections(id, rule_id, rule_name, severity, mitre, event_ids, evidence_id, parser) "
                    "VALUES (2,'h1','Hayabusa rule','medium',[],[2],'E001','hayabusa')")
    finally:
        con.close()


def test_timeline_family_and_parser_filters(case_root, tmp_path):
    case_dir = _tool_case(case_root)
    _timeline_db(case_dir)
    api = _api(case_root, tmp_path)
    t = call(api, "GET", "/api/cases/case%20t/timeline", {"family": "execution"}).body
    assert [r["event_id"] for r in t["rows"]] == [1]
    t = call(api, "GET", "/api/cases/case%20t/timeline", {"parser": "yara_scan"}).body
    assert [r["event_id"] for r in t["rows"]] == [4]
    t = call(api, "GET", "/api/cases/case%20t/timeline", {"parser": "x' OR '1'='1"}).body
    assert t["rows"] == [] and t["total"] == 0  # bound, not spliced
    # A6: events without a timestamp are hidden by default, shown last with has_ts=false
    t = call(api, "GET", "/api/cases/case%20t/timeline").body
    assert [r["event_id"] for r in t["rows"]] == [1, 2, 4]
    t = call(api, "GET", "/api/cases/case%20t/timeline", {"has_ts": "false"}).body
    assert [r["event_id"] for r in t["rows"]] == [1, 2, 4, 3] and t["total"] == 4


def test_timeline_facets(case_root, tmp_path):
    case_dir = _tool_case(case_root)
    _timeline_db(case_dir)
    api = _api(case_root, tmp_path)
    f = call(api, "GET", "/api/cases/case%20t/timeline/facets").body
    assert f == {"families": ["eventlogs", "execution", "malware", "persistence"],
                 "parsers": ["ez_evtxecmd", "ez_pecmd", "ez_recmd", "yara_scan"],
                 "artifacts": ["evtx", "prefetch", "registry", "yara"]}
    busy = Api(case_root, _LiveRuns(tmp_path), settings=_settings(tmp_path))
    assert call(busy, "GET", "/api/cases/case%20t/timeline/facets").status == 503


class _LiveRuns(RunManager):
    def __init__(self, tmp_path):
        super().__init__(holder=lambda d: None, runtime_dir=tmp_path / "rt")

    def live(self, case_dir):
        return {"pid": 1, "run_id": RUN}


def test_detections_filter_yara(case_root, tmp_path):
    case_dir = _tool_case(case_root)
    _timeline_db(case_dir)
    api = _api(case_root, tmp_path)
    d = call(api, "GET", "/api/cases/case%20t/detections").body
    assert d["total"] == 2 and len(d["rows"]) == 2
    d = call(api, "GET", "/api/cases/case%20t/detections", {"parser": "yara_scan"}).body
    assert d["total"] == 1
    row = d["rows"][0]
    assert set(row) >= {"id", "rule_id", "rule_name", "severity", "mitre", "event_id", "ts", "object_path",
                        "message", "parser", "evidence_id"}
    assert row["rule_name"] == "Synthetic_Rule" and row["event_id"] == 4 and row["mitre"] == ["T1059"]
    assert row["object_path"] == "C:/obj4" and row["message"] == "rule hit" and row["ts"].startswith("2026-12-02T10:02")
    d = call(api, "GET", "/api/cases/case%20t/detections", {"page_size": "1", "page": "2"}).body
    assert len(d["rows"]) == 1 and d["page"] == 2


def test_detections_carry_the_file_sha256_of_the_cited_event(case_root, tmp_path):
    """Task 11: the YARA hits list shows the matched file's sha256 (yara_scan's raw_ref ends in
    #sha256=<hex>); any other raw_ref gives null."""
    case_dir = _tool_case(case_root)
    _timeline_db(case_dir)
    sha = "ab" * 32
    con = open_store(case_dir / "_system" / "case.duckdb")
    try:
        con.execute("UPDATE events SET raw_ref = ? WHERE id = 4", [f"E001:yara:core:Synthetic_Rule:x/a b.exe#sha256={sha}"])
        con.execute("UPDATE events SET raw_ref = ? WHERE id = 2", ["E001:evtx:Security.evtx#12"])
    finally:
        con.close()
    api = _api(case_root, tmp_path)
    rows = {r["id"]: r for r in call(api, "GET", "/api/cases/case%20t/detections").body["rows"]}
    assert rows[1]["file_sha256"] == sha and rows[1]["raw_ref"].endswith(f"#sha256={sha}")
    assert rows[2]["file_sha256"] is None
    con = open_store(case_dir / "_system" / "case.duckdb")
    try:
        con.execute("UPDATE events SET raw_ref = ? WHERE id = 4", ["E001:yara:core:R:x#sha256=unhashed"])
    finally:
        con.close()
    rows = {r["id"]: r for r in call(api, "GET", "/api/cases/case%20t/detections").body["rows"]}
    assert rows[1]["file_sha256"] is None


def test_detail_has_the_evidence_paths_of_the_latest_run(case_root, tmp_path):
    """Task 11: Resume re-posts the case with the evidence paths its latest run was started with."""
    case_dir = _tool_case(case_root)
    log = ActivityLog(case_dir, "20261208T100000Z")
    log.event("system", "run_started", "system:cli", "run",
              details={"case": "case t", "evidence": ["D:/ev dir/a.E01", "D:/ev dir/b.csv"]})
    api = _api(case_root, tmp_path)
    d = call(api, "GET", "/api/cases/case%20t").body
    assert d["evidence_paths"] == ["D:/ev dir/a.E01", "D:/ev dir/b.csv"]
    # a run without the evidence in its start record (the fixture run above): an empty list
    other = case_root / "case u"
    other.mkdir()
    (other / "case.json").write_text(json.dumps({"layout": 2, "case": "case u"}), encoding="utf-8")
    ActivityLog(other.resolve(), RUN).event("system", "run_started", "system:cli", "run",
                                            details={"evidence": ["ok", 3, None, ""]})
    assert call(api, "GET", "/api/cases/case%20u").body["evidence_paths"] == ["ok"]


# -- open-in ----------------------------------------------------------------------------------

class _Launch:
    def __init__(self):
        self.calls = []

    def __call__(self, exe, path):
        self.calls.append((Path(exe), Path(path)))


def _gui_ok(monkeypatch, tmp_path):
    exe = tmp_path / "tools dir" / "eztools" / "TimelineExplorer" / "TimelineExplorer.exe"
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_bytes(b"MZ")
    st = SimpleNamespace(available=True, exe=exe, reason="ok", detail="")
    monkeypatch.setattr(openin, "tool_status", lambda name, settings: st)
    monkeypatch.setattr(openin, "is_windows", lambda: True)
    return exe


def test_open_in_launches_allowlisted_gui(case_root, tmp_path, monkeypatch):
    case_dir = _tool_case(case_root)
    exe = _gui_ok(monkeypatch, tmp_path)
    launch = _Launch()
    openin.open_in(case_dir, "TimelineExplorer", "03_parsed/HOST1/ez/PECmd/pecmd.csv", _settings(tmp_path),
                   launcher=launch)
    assert launch.calls == [(exe, (case_dir / "03_parsed/HOST1/ez/PECmd/pecmd.csv").resolve())]
    api = _api(case_root, tmp_path, launcher=launch)
    body = json.dumps({"tool": "TimelineExplorer", "path": "03_parsed\\HOST1\\ez\\PECmd\\pecmd.csv"}).encode()
    r = call(api, "POST", "/api/cases/case%20t/open", body=body)
    assert r.status == 200 and r.body == {"ok": True} and len(launch.calls) == 2


def test_open_in_default_launcher_argv(monkeypatch, tmp_path):
    seen = {}

    def fake_popen(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        return SimpleNamespace(pid=1)

    monkeypatch.setattr(openin.subprocess, "Popen", fake_popen)
    exe = tmp_path / "a dir" / "X.exe"
    openin._popen(exe, tmp_path / "f.csv")
    assert seen["argv"] == [str(exe), str(tmp_path / "f.csv")]
    kw = seen["kw"]
    assert kw["cwd"] == str(exe.parent) and kw["shell"] is False and kw["close_fds"] is True
    assert kw["stdin"] == kw["stdout"] == kw["stderr"] == subprocess.DEVNULL
    if os.name == "nt":
        assert kw["creationflags"] == subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP


def _junction(link: Path, target: Path) -> None:
    if os.name != "nt":
        pytest.skip("directory junctions are Windows-only")
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    if r.returncode != 0 or not link.is_dir():
        pytest.skip("cannot create a directory junction")


@pytest.mark.parametrize("tool,rel,status", [
    ("NoSuchTool", "03_parsed/HOST1/ez/PECmd/pecmd.csv", 403),
    ("PECmd", "03_parsed/HOST1/ez/PECmd/pecmd.csv", 403),
    ("TimelineExplorer", "..\\x.csv", 400),
    ("TimelineExplorer", "C:\\x.csv", 400),
    ("TimelineExplorer", "\\\\h\\s\\x.csv", 400),
    ("TimelineExplorer", "03_parsed/HOST1/ez/PECmd/pecmd.csv:ads", 400),
    ("TimelineExplorer", "-x.csv", 400),
    ("TimelineExplorer", "_system\\case.duckdb", 403),
    ("TimelineExplorer", "03_parsed/HOST1/tool.exe", 403),
    ("TimelineExplorer", "03_parsed/HOST1/jx/out.csv", 400),
    ("TimelineExplorer", "03_parsed/HOST1/missing.csv", 404),
])
def test_open_in_rejects(case_root, tmp_path, monkeypatch, tool, rel, status):
    case_dir = _tool_case(case_root)
    (case_dir / "_system" / "case.duckdb").write_bytes(b"x")
    (case_dir / "03_parsed" / "HOST1" / "tool.exe").write_bytes(b"MZ")
    if "jx" in rel:
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "out.csv").write_text("a\n", encoding="utf-8")
        _junction(case_dir / "03_parsed" / "HOST1" / "jx", outside)
    _gui_ok(monkeypatch, tmp_path)
    launch = _Launch()
    with pytest.raises(openin.OpenError) as ei:
        openin.open_in(case_dir, tool, rel, _settings(tmp_path), launcher=launch)
    assert ei.value.status == status, ei.value.detail
    api = _api(case_root, tmp_path, launcher=launch)
    r = call(api, "POST", "/api/cases/case%20t/open", body=json.dumps({"tool": tool, "path": rel}).encode())
    assert r.status == status
    assert launch.calls == []


def test_open_in_ezviewer_refuses_evidence_and_extracted_files(case_root, tmp_path, monkeypatch):
    case_dir = _tool_case(case_root)
    for rel in ("01_evidence/attacker.docx", "02_extracted/HOST1/C/Users/x/note.txt", "02_Extracted/h/y.pdf"):
        p = case_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"synthetic")
    ok = case_dir / "03_parsed" / "HOST1" / "summary.txt"
    ok.write_text("analysis output", encoding="utf-8")
    exe = _gui_ok(monkeypatch, tmp_path)
    launch = _Launch()
    api = _api(case_root, tmp_path, launcher=launch)
    for rel in ("01_evidence/attacker.docx", "02_extracted/HOST1/C/Users/x/note.txt", "02_Extracted/h/y.pdf"):
        with pytest.raises(openin.OpenError) as ei:
            openin.open_in(case_dir, "EZViewer", rel, _settings(tmp_path), launcher=launch)
        assert ei.value.status == 403 and "only opens analysis outputs" in ei.value.detail
        r = call(api, "POST", "/api/cases/case%20t/open", body=json.dumps({"tool": "EZViewer", "path": rel}).encode())
        assert r.status == 403
    assert launch.calls == []
    openin.open_in(case_dir, "EZViewer", "03_parsed/HOST1/summary.txt", _settings(tmp_path), launcher=launch)
    assert launch.calls == [(exe, ok.resolve())]


def test_open_in_unavailable_and_not_windows(case_root, tmp_path, monkeypatch):
    case_dir = _tool_case(case_root)
    rel = "03_parsed/HOST1/ez/PECmd/pecmd.csv"
    launch = _Launch()
    monkeypatch.setattr(openin, "is_windows", lambda: True)
    monkeypatch.setattr(openin, "tool_status", lambda n, s: SimpleNamespace(
        available=False, exe=None, reason="not_installed", detail="not installed: run the installer"))
    with pytest.raises(openin.OpenError) as ei:
        openin.open_in(case_dir, "TimelineExplorer", rel, _settings(tmp_path), launcher=launch)
    assert ei.value.status == 409 and "not installed" in ei.value.detail
    monkeypatch.setattr(openin, "is_windows", lambda: False)
    with pytest.raises(openin.OpenError) as ei:
        openin.open_in(case_dir, "TimelineExplorer", rel, _settings(tmp_path), launcher=launch)
    assert ei.value.status == 501
    assert launch.calls == []
    api = _api(case_root, tmp_path, launcher=launch)
    for body in (b"not json", b"[]", json.dumps({"tool": 1, "path": rel}).encode()):
        assert call(api, "POST", "/api/cases/case%20t/open", body=body).status == 400
    assert call(api, "GET", "/api/cases/case%20t/open").status == 405


# -- HTTP: token, Host and Origin cover the POSTs -----------------------------------------------

@pytest.fixture
def server(tmp_path, case_root, monkeypatch):
    _tool_case(case_root)
    _questions(case_root / "case t")
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<!doctype html>", encoding="utf-8")
    runs = RunManager(holder=lambda d: None, runtime_dir=tmp_path / "rt")
    srv = ConsoleServer(case_root, port=0, token=TOKEN, runs=runs, static_dir=static, settings=_settings(tmp_path))
    launch = _Launch()
    srv.api.launcher = launch
    srv.launch = launch
    _gui_ok(monkeypatch, tmp_path)
    srv.start_in_thread()
    try:
        yield srv
    finally:
        srv.shutdown()


def _post(srv, path, body: dict, *, cookie=True, origin=None, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    data = json.dumps(body).encode()
    h = {"Host": host or f"127.0.0.1:{srv.port}", "Content-Type": "application/json",
         "Content-Length": str(len(data))}
    if cookie:
        h["Cookie"] = f"dfir_console_{srv.port}={TOKEN}"
    if origin:
        h["Origin"] = origin
    try:
        conn.request("POST", path, body=data, headers=h)
        r = conn.getresponse()
        return r.status, json.loads(r.read() or b"{}")
    finally:
        conn.close()


def test_open_endpoint_requires_token_and_origin(server):
    body = {"tool": "TimelineExplorer", "path": "03_parsed/HOST1/ez/PECmd/pecmd.csv"}
    path = "/api/cases/case%20t/open"
    assert _post(server, path, body, cookie=False)[0] == 401
    assert _post(server, path, body, origin="http://evil.example")[0] == 403
    assert _post(server, path, body, host="evil.example")[0] == 403
    assert server.launch.calls == []
    st, out = _post(server, path, body, origin=f"http://127.0.0.1:{server.port}")
    assert st == 200 and out == {"ok": True} and len(server.launch.calls) == 1


# -- A1: answering questions ------------------------------------------------------------------

def _questions(case_dir: Path) -> None:
    state = case_dir / "_system" / "state"
    state.mkdir(parents=True, exist_ok=True)
    qs = [
        {"id": "Q1", "kind": "year", "evidence_id": "E001", "label": "x", "text": "Which year?",
         "samples": [], "guesses": [], "status": "open", "answer": None, "answered_utc": None, "applied": False},
        {"id": "Q2", "kind": "host", "evidence_id": "E001", "label": "x", "text": "Which host?",
         "samples": [], "guesses": [], "status": "open", "answer": None, "answered_utc": None, "applied": False},
    ]
    (state / "questions.json").write_text(json.dumps({"questions": qs}), encoding="utf-8")


def test_answer_endpoint_uses_the_shared_answer_path(case_root, tmp_path, monkeypatch):
    case_dir = _tool_case(case_root)
    _questions(case_dir)
    from dfir import questions as qmod
    seen = []
    real = qmod.answer_question

    def spy(*a, **kw):
        seen.append((a, kw))
        return real(*a, **kw)

    monkeypatch.setattr(qmod, "answer_question", spy)
    api = _api(case_root, tmp_path)
    r = call(api, "POST", "/api/cases/case%20t/questions/Q1/answer", body=json.dumps({"value": "2025"}).encode())
    assert r.status == 200, r.body
    assert r.body["ok"] is True and r.body["id"] == "Q1" and r.body["answer"] == "2025"
    assert len(seen) == 1
    q1 = next(q for q in qmod.load_state(qmod.Case.at(case_dir))["questions"] if q["id"] == "Q1")
    assert q1["status"] == "answered" and q1["answer"] == "2025" and q1["applied"] is False
    assert not (case_dir / "_system" / "state" / "questions.lock").exists()


@pytest.mark.parametrize("qid,body,status", [
    ("Q1", {"value": "not a year"}, 400),
    ("Q1", {"value": ""}, 400),
    ("Q1", {"value": 2025}, 400),
    ("Q1", {}, 400),
    ("Q99", {"value": "2025"}, 404),
    ("Qx", {"value": "2025"}, 400),
    ("..", {"value": "2025"}, 400),
])
def test_answer_endpoint_rejects(case_root, tmp_path, qid, body, status):
    case_dir = _tool_case(case_root)
    _questions(case_dir)
    api = _api(case_root, tmp_path)
    r = call(api, "POST", f"/api/cases/case%20t/questions/{qid}/answer", body=json.dumps(body).encode())
    assert r.status == status, r.body
    from dfir import questions as qmod
    assert all(q["status"] == "open" for q in qmod.load_state(qmod.Case.at(case_dir))["questions"])


@pytest.mark.parametrize("exc,status", [
    (PermissionError("denied"), 409),
    (OSError("disk"), 409),
    (ValueError("case layout 9 is not supported"), 400),
    (RuntimeError("boom"), 500),
])
def test_answer_endpoint_error_mapping(case_root, tmp_path, monkeypatch, exc, status):
    _tool_case(case_root)
    from dfir import questions as qmod

    def boom(*a, **kw):
        raise exc
    monkeypatch.setattr(qmod, "answer_question", boom)
    api = _api(case_root, tmp_path)
    r = call(api, "POST", "/api/cases/case%20t/questions/Q1/answer", body=json.dumps({"value": "2025"}).encode())
    assert r.status == status
    if status == 400:
        assert r.body["detail"] == "case layout 9 is not supported"
    if status == 500:
        assert "boom" not in r.body["detail"]


def test_settings_problem_reported_once(case_root, tmp_path, capsys):
    from dfir.console import api as api_mod
    _tool_case(case_root)
    cfg = tmp_path / "bad config"
    cfg.mkdir()
    (cfg / "settings.yaml").write_text("workers: [unclosed\n", encoding="utf-8")
    s1, p1 = api_mod.default_settings(cfg)
    s2, p2 = api_mod.default_settings(cfg)
    assert p1 and p1 == p2 and "settings.yaml" in p1 and "built-in defaults" in p1
    assert capsys.readouterr().err.count("could not be loaded") == 1
    assert s1.artifact_engine and s1.dissect_plugin_groups == {}
    a = Api(case_root, RunManager(holder=lambda d: None, runtime_dir=tmp_path / "rt", config=cfg))
    d = call(a, "GET", "/api/cases/case%20t").body
    assert d["settings_problem"] == p1
    assert call(_api(case_root, tmp_path), "GET", "/api/cases/case%20t").body["settings_problem"] is None


def test_answer_endpoint_method_and_cli_share_function(case_root, tmp_path):
    case_dir = _tool_case(case_root)
    _questions(case_dir)
    api = _api(case_root, tmp_path)
    assert call(api, "GET", "/api/cases/case%20t/questions/Q1/answer").status == 405
    import inspect
    from dfir import cli
    assert "answer_question" in inspect.getsource(cli.answer)


def test_answer_endpoint_requires_token_and_origin(server):
    path = "/api/cases/case%20t/questions/Q2/answer"
    assert _post(server, path, {"value": "WS9"}, cookie=False)[0] == 401
    assert _post(server, path, {"value": "WS9"}, origin="http://evil.example")[0] == 403
    st, out = _post(server, path, {"value": "WS9"}, origin=f"http://localhost:{server.port}")
    assert st == 200 and out["answer"] == "WS9"


# -- A2: analysis status ----------------------------------------------------------------------

def _run_with(case_dir: Path, run_id: str, fn) -> None:
    log = ActivityLog(case_dir, run_id)
    log.event("system", "run_started", "system:cli", "run")
    fn(log)
    log.event("system", "run_finished", "system:cli", "run", status="done")


def test_analysis_status(case_root, tmp_path, monkeypatch):
    case_dir = _tool_case(case_root)
    api = _api(case_root, tmp_path)
    d = call(api, "GET", "/api/cases/case%20t").body
    assert d["analysis"] == {"state": "not_started", "reason": None, "fix": None}

    monkeypatch.setenv("DFIR_TEST_SECRET_VALUE", "v" * 20)
    _run_with(case_dir, "20261207T110000Z", lambda log: log.event(
        "analysis", "model_credentials_missing", "system:cli", "model_credentials", status="skipped",
        message="no model credentials"))
    d = call(api, "GET", "/api/cases/case%20t").body
    assert d["analysis"] == {"state": "skipped", "reason": "no model credentials",
                             "fix": "set ANTHROPIC_API_KEY (or configure config/models.yaml) and resume the case"}
    assert "v" * 20 not in json.dumps(d)

    def failed(log):
        a = log.start("analysis", "agent_started", "agent:lead", "run", details={"model": "m"})
        a.finish("failed", error="model_error: rate limited")
    _run_with(case_dir, "20261207T120000Z", failed)
    d = call(api, "GET", "/api/cases/case%20t").body
    assert d["analysis"]["state"] == "failed" and "rate limited" in d["analysis"]["reason"]

    def ran(log):
        a = log.start("analysis", "agent_started", "agent:lead", "run", details={"model": "m"})
        a.finish("done")
    _run_with(case_dir, "20261207T130000Z", ran)
    assert call(api, "GET", "/api/cases/case%20t").body["analysis"] == {"state": "ran", "reason": None, "fix": None}
    listing = call(api, "GET", "/api/cases").body
    assert listing[0]["analysis"]["state"] == "ran"


def test_analysis_failure_reason_redacts_token_like_runs():
    value = "sk-" + "z" * 6 + "q" * 6  # built at runtime: low entropy, not a real key shape
    recs = [{"seq": 1, "kind": "agent_started", "actor": "agent:lead", "action_id": 1},
            {"seq": 2, "kind": "agent_started", "actor": "agent:lead", "action_id": 1, "status": "failed",
             "error": f"auth rejected for {value} at C:/a dir/x"}]
    out = derive.analysis_status(recs)
    assert out["state"] == "failed" and value not in out["reason"] and "[redacted]" in out["reason"]
    assert "C:/a dir/x" in out["reason"]


def test_analysis_skipped_without_agent():
    recs = [{"seq": 1, "kind": "phase_started", "phase": "analysis", "action_id": 1},
            {"seq": 2, "kind": "phase_finished", "phase": "analysis", "action_id": 1, "status": "done",
             "message": "lead skipped"}]
    assert derive.analysis_status(recs)["state"] == "skipped"


# -- A3 / A5: evidence processing and the attached-item note ----------------------------------

def test_evidence_processing(case_root, tmp_path):
    case_dir = _tool_case(case_root)
    _manifest(case_dir, [
        {"evidence_id": "E001", "label": "HOST1"},
        {"evidence_id": "E002", "status": "attached", "kind": "imaging_log", "playbook": None,
         "notes": ["no M1 playbook for imaging_log", "attached to E001"]},
        {"evidence_id": "E003"},
        {"evidence_id": "E004"},
        {"evidence_id": "E005"},
    ])
    log = ActivityLog(case_dir, "20261207T140000Z")
    log.event("system", "run_started", "system:cli", "run")
    ex = log.start("examination", "phase_started", "system:cli", "examination")
    _step(log, case_dir, "E001", "ez_pecmd", "done", rows=3)
    _step(log, case_dir, "E001", "ez_lecmd", "partial", rows=1)
    _step(log, case_dir, "E003", "ez_pecmd", "done", rows=3)
    _step(log, case_dir, "E003", "ez_lecmd", "done", rows=0)
    _step(log, case_dir, "E004", "ez_pecmd", "failed", notes=["boom"])
    _step(log, case_dir, "E005", "ez_pecmd", "done", rows=0, notes=["no PECmd input in 02_extracted"])
    ex.finish("done")
    log.event("system", "run_finished", "system:cli", "run", status="done")
    api = _api(case_root, tmp_path)
    ev = {i["evidence_id"]: i for i in call(api, "GET", "/api/cases/case%20t/evidence").body}
    assert ev["E001"]["processing"] == "parsed_with_limitations"
    assert ev["E002"]["processing"] == "not_started" and ev["E002"]["status"] == "attached"
    assert ev["E003"]["processing"] == "parsed" and ev["E003"]["status"] == "pending"
    assert ev["E004"]["processing"] == "failed"
    assert ev["E005"]["processing"] == "parsed_with_limitations"
    assert ev["E002"]["notes"] == ["attached to E001"]  # A5: no stale playbook note
    assert ev["E003"]["notes"] == []


def test_processing_status_skipped_steps():
    ok = {"status": "done", "notes": []}
    skip = {"status": "skipped", "notes": ["no input"]}
    assert derive.processing_status([skip, dict(skip)]) == "not_started"
    assert derive.processing_status([ok, skip]) == "parsed_with_limitations"
    assert derive.processing_status([ok]) == "parsed"
    assert derive.processing_status([{"status": "failed"}, skip]) == "failed"


# -- A4 / A7: one definition for the counts ---------------------------------------------------

def test_identification_and_preservation_counts_agree():
    def ident(seq, eid, status):
        return {"seq": seq, "kind": "step_finished", "phase": "identification", "action": "identify",
                "action_id": seq, "evidence_id": eid, "details": {"status": status}}
    recs = [{"seq": 1, "kind": "phase_started", "phase": "identification", "action_id": 1},
            ident(2, "E1", "pending"), ident(3, "E2", "pending"), ident(4, "E3", "attached"),
            {"seq": 5, "kind": "phase_finished", "phase": "identification", "action_id": 1, "status": "done"},
            {"seq": 6, "kind": "phase_started", "phase": "preservation", "action_id": 6},
            {"seq": 7, "kind": "step_started", "phase": "preservation", "action": "hash", "evidence_id": "E1",
             "action_id": 7},
            {"seq": 8, "kind": "step_finished", "phase": "preservation", "action": "hash", "evidence_id": "E1",
             "action_id": 7, "status": "done"},
            {"seq": 9, "kind": "step_started", "phase": "preservation", "action": "hash", "evidence_id": "E3",
             "action_id": 9},
            {"seq": 10, "kind": "step_finished", "phase": "preservation", "action": "hash", "evidence_id": "E3",
             "action_id": 9, "status": "done"},
            {"seq": 11, "kind": "phase_finished", "phase": "preservation", "action_id": 6, "status": "done"}]
    manifest = [{"evidence_id": "E1", "status": "pending", "sha256": "1" * 64},
                {"evidence_id": "E2", "status": "pending", "sha256": "2" * 64},
                {"evidence_id": "E3", "status": "attached", "sha256": "3" * 64}]
    c = derive.evidence_counts(recs, manifest)
    assert c == {"items": 2, "attached": 1, "hashed": 2, "attached_hashed": 1}
    info = {p["phase"]: p["info"] for p in derive.phase_states(recs, False, manifest)}
    assert info["identification"] == "2 items (+1 attached)"
    assert info["preservation"] == "2/2 hashed (+1 attached)"
    n_ident = int(info["identification"].split()[0])
    assert n_ident == int(info["preservation"].split("/")[1].split()[0])


def test_step_counts_one_helper(case_root, tmp_path):
    _tool_case(case_root)
    api = _api(case_root, tmp_path)
    d = call(api, "GET", "/api/cases/case%20t").body
    steps = call(api, "GET", "/api/cases/case%20t/steps").body
    c = derive.step_counts(steps)
    assert c == {"total": 6, "finished": 6, "done": 5, "running": 0}
    exam = next(p for p in d["phases"] if p["phase"] == "examination")
    assert exam["counts"] == c
    assert exam["info"] == "6/6 steps finished (5 done), 0 running"
