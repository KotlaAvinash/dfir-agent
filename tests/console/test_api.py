"""Console API handler tests: routing, shapes, fallbacks. No HTTP, no real runs."""
import json
from pathlib import Path

import pytest

from dfir.console import db
from dfir.console.api import Api, Request, Response
from dfir.console.runs import RunManager, StartError
from .conftest import RUN_ID, add_agent_run, make_case

BUSY = "the case database is in use by the running case; try again when the run finishes"


class FakeRuns(RunManager):
    def __init__(self, tmp_path, *, start_error=None, is_live=False, holder_rec=None):
        super().__init__(holder=lambda d: None, runtime_dir=tmp_path / "rt")
        self.started = []
        self.stopped = []
        self.start_error = start_error
        self.is_live = is_live or holder_rec is not None
        self.holder_rec = holder_rec or {"pid": 1, "run_id": None}

    def start(self, case_dir, case_id, evidence, brief):
        if self.start_error:
            raise self.start_error
        self.started.append((Path(case_dir), case_id, list(evidence), brief))
        return "R1"

    def live(self, case_dir):
        return dict(self.holder_rec) if self.is_live else None

    def stop(self, case_dir):
        if not self.is_live:
            raise StartError(409, "no run in progress")
        self.stopped.append(Path(case_dir))


@pytest.fixture
def api(case_root, tmp_path):
    return Api(case_root, RunManager(holder=lambda d: None, runtime_dir=tmp_path / "rt"))


def call(api, method, path, query=None, body=b""):
    return api.handle(Request(method, path, query or {}, {}, body))


def get(api, _url, **query):
    r = call(api, "GET", _url, query)
    assert isinstance(r, Response)
    return r


def keys(obj):
    return set(obj.keys())


def check_keys(obj, required, optional=()):
    assert set(required) <= keys(obj) <= set(required) | set(optional), keys(obj) ^ set(required)


SUMMARY = {"id", "status", "phase", "started", "evidence_count", "finding_count", "event_count", "analysis"}
DETAIL = SUMMARY | {"run_id", "runs", "has_activity_log", "elapsed_s", "brief", "phases", "agents_active",
                    "tools_running", "last_seq", "open_questions", "case_dir", "settings_problem",
                    "evidence_paths"}
STEP = {"step_id", "action_id", "tool", "tool_version", "action", "evidence_id", "status", "rows",
        "elapsed_s", "timeout_s", "command", "outputs", "log_path", "log_tail", "error", "worker_slot",
        "family", "tool_name", "raw_files", "log", "notes", "engine"}
AGENT = {"name", "role", "model", "status", "run_id", "current_action", "steps_used", "step_budget", "log_path"}
TRAIL = {"index", "ts", "step", "kind", "text", "tool", "args", "is_error"}
FINDING = {"id", "title", "severity", "status", "agent", "mitre", "event_ids", "summary", "reason",
           "recorded_ts"}
CITED = {"event_id", "ts_utc", "host", "user", "artifact", "event_type", "message", "raw_ref", "exists"}
ROW = {"event_id", "ts_utc", "host", "user", "artifact", "event_type", "message", "raw_ref", "cited_by"}
CUSTODY = {"ts", "event", "evidence_id", "detail", "sha256", "md5", "activity_seq"}


def test_contract_shapes(api, case_root):
    make_case(case_root)
    listing = get(api, "/api/cases").body
    assert len(listing) == 1 and keys(listing[0]) == SUMMARY
    d = get(api, "/api/cases/case-a").body
    assert DETAIL <= keys(d) <= DETAIL | {"hypotheses"}
    assert [p["phase"] for p in d["phases"]] == ["identification", "preservation", "examination",
                                                 "analysis", "reporting"]
    assert keys(d["phases"][0]) == {"phase", "status", "progress", "info"}
    steps = get(api, "/api/cases/case-a/steps").body
    assert steps and all(keys(s) == STEP for s in steps)
    agents = get(api, "/api/cases/case-a/agents").body
    assert agents and all(keys(a) == AGENT for a in agents)
    tr = get(api, "/api/cases/case-a/agents/lead/trail").body
    assert keys(tr) == {"entries", "next_after"} and tr["entries"]
    assert all(keys(e) == TRAIL for e in tr["entries"])
    fl = get(api, "/api/cases/case-a/findings").body
    assert len(fl) == 2
    for f in fl:
        check_keys(f, FINDING, {"confidence", "contested"})
    fd = get(api, "/api/cases/case-a/findings/F1").body
    check_keys(fd, FINDING | {"cited_events"}, {"confidence", "contested"})
    for c in fd["cited_events"]:
        check_keys(c, CITED, {"source_file"})
    tl = get(api, "/api/cases/case-a/timeline").body
    assert keys(tl) == {"rows", "page", "page_size", "total"} and tl["rows"]
    for r in tl["rows"]:
        assert keys(r) == ROW | {"source_file"}
    cu = get(api, "/api/cases/case-a/custody").body
    assert cu and all(CUSTODY <= keys(c) <= CUSTODY | {"run_id"} for c in cu)
    act = get(api, "/api/cases/case-a/activity").body
    assert keys(act) == {"records", "next_after_seq", "total"}
    ev = get(api, "/api/cases/case-a/evidence").body
    assert [i["evidence_id"] for i in ev] == ["E001", "E002", "E003"]
    q = get(api, "/api/cases/case-a/questions").body
    assert [x["id"] for x in q] == ["Q1", "Q2"]


def test_detail_values(api, case_root):
    case_dir = make_case(case_root)
    d = get(api, "/api/cases/case-a").body
    assert d["id"] == "case-a"
    assert d["status"] == "done"
    assert d["phase"] == "reporting"
    assert d["runs"] == [RUN_ID] and d["run_id"] == RUN_ID
    assert d["last_seq"] == api._cache.get(case_dir).last_seq()
    assert d["open_questions"] == 1
    assert d["evidence_count"] == 3
    assert d["finding_count"] == 2
    assert d["event_count"] == 3
    assert d["case_dir"] == str(case_dir.resolve())
    assert d["has_activity_log"] is True
    assert d["brief"] == "Synthetic brief."
    assert d["evidence_paths"] == ["E001.E01", "E002.csv"]
    steps = get(api, "/api/cases/case-a/steps").body
    hay = next(s for s in steps if s["tool"] == "hayabusa")
    out = hay["outputs"][0]
    assert Path(out["path"]).is_relative_to(Path(d["case_dir"]))
    assert api.detail(case_dir, "case-a")["case_dir"] == d["case_dir"]


def test_legacy_case(api, case_root):
    legacy = case_root / "old"
    legacy.mkdir()
    (legacy / "case.json").write_text(json.dumps({"layout": 1}), encoding="utf-8")
    d = get(api, "/api/cases/old").body
    assert d["status"] == "idle"
    assert d["has_activity_log"] is False
    assert all(p["status"] == "not_started" for p in d["phases"])
    assert d["last_seq"] == 0 and d["runs"] == [] and d["run_id"] is None
    assert d["phase"] is None
    for sub in ("evidence", "steps", "agents", "findings", "custody", "questions"):
        r = get(api, f"/api/cases/old/{sub}")
        assert r.status == 200 and r.body == [], sub
    act = get(api, "/api/cases/old/activity").body
    assert act == {"records": [], "next_after_seq": None, "total": 0}
    tl = get(api, "/api/cases/old/timeline").body
    assert tl["rows"] == [] and tl["total"] == 0
    assert get(api, "/api/cases/old/findings/F1").status == 404
    assert get(api, "/api/cases/old/agents/lead/trail").status == 404


def test_activity_paging_contract(api, case_root):
    make_case(case_root)
    total = len(api._cache.get(case_root / "case-a").records())
    page = get(api, "/api/cases/case-a/activity").body
    assert page["total"] == total and len(page["records"]) == min(total, 200)
    assert get(api, "/api/cases/case-a/activity", limit="abc").body == page
    assert get(api, "/api/cases/case-a/activity", limit="5000").body["total"] == total
    huge = "9" * 5000
    assert get(api, "/api/cases/case-a/activity", limit=huge).status == 200
    assert get(api, "/api/cases/case-a/activity", after_seq=huge).body["records"] == []
    assert get(api, "/api/cases/case-a/activity", after_seq="-" + huge).status == 200
    assert get(api, "/api/cases/case-a/agents/lead/trail", after=huge).status == 200
    assert len(get(api, "/api/cases/case-a/activity", limit="0").body["records"]) == 1
    small = get(api, "/api/cases/case-a/activity", limit="5").body
    assert len(small["records"]) == 5 and small["next_after_seq"] == small["records"][-1]["seq"]
    assert small["total"] == total
    seqs = [r["seq"] for r in small["records"]]
    nxt = get(api, "/api/cases/case-a/activity", limit="5", after_seq=str(seqs[-1])).body
    assert nxt["records"][0]["seq"] > seqs[-1]
    assert get(api, "/api/cases/case-a/activity", after_seq="-4", limit="3").body["records"][0]["seq"] == seqs[0]
    failed = get(api, "/api/cases/case-a/activity", status="failed").body
    assert failed["total"] >= 2 and all(r["status"] == "failed" for r in failed["records"])
    assert get(api, "/api/cases/case-a/activity", run_id="nope").body["total"] == 0
    assert get(api, "/api/cases/case-a/activity", run_id=RUN_ID).body["total"] == total


def test_limit_clamp_reaches_index(api, case_root, monkeypatch):
    from dfir.console.index import ActivityIndex
    make_case(case_root)
    seen = []
    orig = ActivityIndex.page

    def spy(self, **kw):
        seen.append(kw["limit"])
        return orig(self, **kw)

    monkeypatch.setattr(ActivityIndex, "page", spy)
    get(api, "/api/cases/case-a/activity", limit="5000")
    get(api, "/api/cases/case-a/activity", limit="9" * 5000)
    get(api, "/api/cases/case-a/activity", limit="abc")
    get(api, "/api/cases/case-a/activity", limit="-3")
    assert seen == [1000, 1000, 200, 1]
    r = get(api, "/api/cases/case-a/timeline", page_size="9" * 5000)
    assert r.status == 200 and r.body["page_size"] == 500


def test_broken_db_does_not_break_list(api, case_root):
    import duckdb
    make_case(case_root, "good")
    bad = make_case(case_root, "bad", with_db=False)
    con = duckdb.connect(str(bad / "_system" / "case.duckdb"))
    con.close()  # a valid database with no tables
    listing = get(api, "/api/cases").body
    assert {c["id"] for c in listing} == {"good", "bad"}
    d = get(api, "/api/cases/bad").body
    assert d["finding_count"] == 2 and d["event_count"] == 3


def test_findings_ids(api, case_root):
    make_case(case_root)
    a = get(api, "/api/cases/case-a/findings/F1")
    b = get(api, "/api/cases/case-a/findings/1")
    assert a.status == 200 and a.body == b.body and a.body["id"] == "F1"
    assert a.body["recorded_ts"]
    ex = {c["event_id"]: c["exists"] for c in get(api, "/api/cases/case-a/findings/F2").body["cited_events"]}
    assert ex == {3: True, 999: False}
    r = get(api, "/api/cases/case-a/findings/FF1")
    assert r.status == 404 and r.body == {"detail": "finding not found"}
    assert get(api, "/api/cases/case-a/findings/F99").status == 404
    rows = get(api, "/api/cases/case-a/timeline").body["rows"]
    assert next(r for r in rows if r["event_id"] == 1)["cited_by"] == ["F1"]
    assert next(r for r in rows if r["event_id"] == 3)["cited_by"] == ["F2"]


def test_oversized_finding_id_is_404(api, case_root):
    make_case(case_root)
    r = get(api, "/api/cases/case-a/findings/" + "9" * 5000)
    assert r.status == 404 and r.body == {"detail": "finding not found"}
    r = get(api, "/api/cases/case-a/findings/F" + "1" * 31)
    assert r.status == 404


def test_timeline_contract(api, case_root):
    make_case(case_root)
    tl = get(api, "/api/cases/case-a/timeline", page_size="9999", page="0").body
    assert tl["page_size"] == 500 and tl["page"] == 1 and tl["total"] == 3
    assert get(api, "/api/cases/case-a/timeline", page_size="x").body["page_size"] == 100
    assert get(api, "/api/cases/case-a/timeline", page_size="0").body["page_size"] == 1
    r = get(api, "/api/cases/case-a/timeline", **{"from": "nope"})
    assert r.status == 400 and isinstance(r.body["detail"], str)
    r = get(api, "/api/cases/case-a/timeline", to="nope")
    assert r.status == 400
    assert get(api, "/api/cases/case-a/timeline", host="WS02").body["total"] == 1
    assert get(api, "/api/cases/case-a/timeline", q="lsass").body["total"] == 1


def test_timeline_page_out_of_range_is_not_500(api, case_root):
    make_case(case_root)
    for page in ("9" * 30, str(2**62), str(10**12), "9" * 5000):
        r = get(api, "/api/cases/case-a/timeline", page=page, page_size="500")
        assert r.status == 200 and r.body["rows"] == [], page
        assert r.body["page"] < 2**62


def test_files(api, case_root):
    make_case(case_root)
    r = get(api, "/api/cases/case-a/files", path="00_brief/brief.md")
    assert r.status == 200 and r.file is not None and r.file.name == "brief.md"
    assert r.headers["Content-Type"] == "application/octet-stream"
    assert r.headers["Content-Disposition"].startswith("attachment;")
    assert "filename*=UTF-8''brief.md" in r.headers["Content-Disposition"]
    for bad in ("../x", "..\\x", "C:\\x", "/etc/passwd", "\\\\srv\\share\\x", "_system/state/secrets/Q9",
                "a\x00b", ""):
        r = get(api, "/api/cases/case-a/files", path=bad)
        assert r.status == 400 and r.body == {"detail": "invalid path"}, bad
    assert get(api, "/api/cases/case-a/files").status == 400
    r = get(api, "/api/cases/case-a/files", path="00_brief/nothere.md")
    assert r.status == 404 and r.body == {"detail": "file not found"}


def test_files_content_disposition_encoding(api, case_root):
    case_dir = make_case(case_root)
    (case_dir / "00_brief" / "r\u00e9sum\u00e9 1.md").write_text("x", encoding="utf-8")
    r = get(api, "/api/cases/case-a/files", path="00_brief/r\u00e9sum\u00e9 1.md")
    cd = r.headers["Content-Disposition"]
    assert 'filename="r_sum__1.md"' in cd
    assert "filename*=UTF-8''r%C3%A9sum%C3%A9%201.md" in cd


def test_unknown_case_and_encoded_traversal(api, case_root):
    make_case(case_root)
    for path in ("/api/cases/%2E%2E/activity", "/api/cases/..%2Fcase-a", "/api/cases/nope",
                 "/api/cases/nope/bogus", "/api/cases/..%5Ccase-a/steps"):
        r = get(api, path)
        assert r.status == 404 and r.body == {"detail": "case not found"}, path
    assert call(api, "POST", "/api/cases/nope/stop").status == 404
    r = get(api, "/api/cases/%ZZ")
    assert r.status == 400 and isinstance(r.body["detail"], str)
    assert get(api, "/api/cases/case-a%ZZ/steps").status == 400
    assert get(api, "/api/cases/case-a/%E0%A4%A").status == 400
    assert get(api, "/api/cases/%FF/steps").status == 400


def test_routing_edges(api, case_root):
    make_case(case_root)
    assert call(api, "GET", "/") is None
    assert call(api, "GET", "/assets/x.js") is None
    assert call(api, "GET", "/apix") is None
    r = get(api, "/api/nothing")
    assert r.status == 404 and r.body == {"detail": "unknown endpoint"}
    assert get(api, "/api/cases/case-a/bogus").body == {"detail": "unknown endpoint"}
    assert get(api, "/api/cases/case-a/bogus").status == 404
    r = call(api, "DELETE", "/api/cases")
    assert r.status == 405 and r.body == {"detail": "method not allowed"}
    assert call(api, "POST", "/api/cases/case-a/activity").status == 405
    assert call(api, "GET", "/api/cases/case-a/stop").status == 405
    assert call(api, "PUT", "/api/cases/case-a").status == 405
    assert get(api, "/api/cases/case-a/").status == 200


def test_create_case(case_root, tmp_path):
    runs = FakeRuns(tmp_path)
    api = Api(case_root, runs)
    ev = tmp_path / "ev.csv"
    ev.write_text("a", encoding="utf-8")

    def post(payload, raw=None):
        body = raw if raw is not None else json.dumps(payload).encode()
        return call(api, "POST", "/api/cases", body=body)

    assert call(api, "POST", "/api/cases").status == 400
    assert post(None, raw=b"{nope").status == 400
    assert post(None, raw=b"[1]").status == 400
    ok = {"case": "new1", "evidence_paths": [str(ev)], "brief": "b"}
    r = post({**ok, "case": "a/b"})
    assert r.status == 400 and r.body == {"detail": "invalid case id"}
    assert post({**ok, "case": 5}).body == {"detail": "invalid case id"}
    assert post({**ok, "case": ".."}).status == 400
    for bad in ([], "x", [""], [3]):
        r = post({**ok, "evidence_paths": bad})
        assert r.status == 400 and r.body == {"detail": "evidence_paths must be a non-empty list of paths"}
    assert post({**ok, "brief": None}).body == {"detail": "brief must be text"}
    missing = str(tmp_path / "missing.E01")
    r = post({**ok, "evidence_paths": [missing]})
    assert r.status == 400 and r.body == {"detail": f"evidence path not found: {missing}"}
    assert call(api, "POST", "/api/cases", body=b" " * 1_000_001).status == 413
    assert not runs.started

    r = post(ok)
    assert r.status == 201 and r.body == {"id": "new1", "run_id": "R1"}
    assert runs.started[0][1] == "new1" and runs.started[0][2] == [ev.resolve()]
    assert runs.started[0][3] == "b" and runs.started[0][0] == case_root / "new1"

    make_case(case_root, "old")
    n = len(runs.started)
    r = post({**ok, "case": "old"})
    assert r.status == 409 and r.body == {"detail": "case already exists"}
    r = post({**ok, "case": "old", "resume": False})
    assert r.status == 409 and len(runs.started) == n
    r = post({**ok, "case": "old", "resume": True})
    assert r.status == 201 and len(runs.started) == n + 1

    err = Api(case_root, FakeRuns(tmp_path, start_error=StartError(409, "case is busy")))
    r = call(err, "POST", "/api/cases", body=json.dumps({**ok, "case": "new2"}).encode())
    assert r.status == 409 and r.body == {"detail": "case is busy"}


def test_stop(case_root, tmp_path):
    make_case(case_root)
    api = Api(case_root, FakeRuns(tmp_path))
    r = call(api, "POST", "/api/cases/case-a/stop")
    assert r.status == 409 and r.body == {"detail": "no run in progress"}
    live = FakeRuns(tmp_path, is_live=True)
    api = Api(case_root, live)
    r = call(api, "POST", "/api/cases/case-a/stop")
    assert r.status == 200 and r.body == {"ok": True}
    assert live.stopped == [case_root / "case-a"]


def test_live_status(case_root, tmp_path):
    make_case(case_root, finished=False)
    api = Api(case_root, FakeRuns(tmp_path, is_live=True))
    d = get(api, "/api/cases/case-a").body
    assert d["status"] == "running" and d["elapsed_s"] is not None
    ag = get(api, "/api/cases/case-a/agents").body
    assert ag[0]["status"] == "running" and d["agents_active"] == 1


def test_busy_db_fallbacks(api, case_root, monkeypatch):
    make_case(case_root)

    def busy(*a, **k):
        raise db.DbBusy("busy")

    for name in ("counts", "findings", "finding_detail", "timeline"):
        monkeypatch.setattr(db, name, busy)
    d = get(api, "/api/cases/case-a")
    assert d.status == 200
    assert d.body["finding_count"] == 2 and d.body["event_count"] == 3
    fl = get(api, "/api/cases/case-a/findings")
    assert fl.status == 200 and [f["id"] for f in fl.body] == ["F1", "F2"]
    assert get(api, "/api/cases/case-a").status == 200
    for path in ("/api/cases/case-a/findings/F1", "/api/cases/case-a/timeline"):
        r = get(api, path)
        assert r.status == 503 and r.body == {"detail": BUSY}


def test_no_db_findings_come_from_activity(api, case_root):
    make_case(case_root, with_db=False)
    d = get(api, "/api/cases/case-a").body
    assert d["finding_count"] == 2 and d["event_count"] == 3
    fl = get(api, "/api/cases/case-a/findings").body
    assert [f["id"] for f in fl] == ["F1", "F2"]
    fd = get(api, "/api/cases/case-a/findings/1")
    assert fd.status == 200 and fd.body["cited_events"] == [] and fd.body["id"] == "F1"
    assert get(api, "/api/cases/case-a/findings/F9").status == 404
    assert get(api, "/api/cases/case-a/timeline").body["rows"] == []


def test_phase_logs_route(api, case_root):
    make_case(case_root)
    r = get(api, "/api/cases/case-a/phase-logs/examination")
    assert r.status == 200 and r.body["phase"] == "examination"
    assert any(f["kind"] == "tool_log" and f["name"].startswith("E001") for f in r.body["files"])
    r = get(api, "/api/cases/case-a/phase-logs/bogus")
    assert r.status == 404 and r.body == {"detail": "phase not found"}
    assert get(api, "/api/cases/case-a/phase-logs/analysis", offset="zz").status == 200
    assert get(api, "/api/cases/case-a/phase-logs/analysis", offset="-5").status == 200


def test_trail_run_override_and_unknown_agent(api, case_root):
    make_case(case_root)
    assert get(api, "/api/cases/case-a/agents/nobody/trail").body == {"detail": "agent not found"}
    assert get(api, "/api/cases/case-a/agents/lead/trail", run_id="zzz").status == 404
    t = get(api, "/api/cases/case-a/agents/lead/trail", run_id=RUN_ID).body
    assert t["entries"]
    first = t["entries"][0]["index"]
    nxt = get(api, "/api/cases/case-a/agents/lead/trail", after=str(first)).body
    assert all(e["index"] > first for e in nxt["entries"])
    assert get(api, "/api/cases/case-a/agents/lead/trail", after="x").body == t


def test_stream_case(api, case_root):
    make_case(case_root)
    got = api.stream_case("case-a")
    assert got is not None and got[0] == case_root / "case-a"
    assert got[1].last_seq() > 0
    assert api.stream_case("..") is None
    assert api.stream_case("nope") is None


# -- final review fix wave ---------------------------------------------------------

@pytest.mark.parametrize("holder", [{"pid": 1, "run_id": None}, {"pid": 1, "run_id": RUN_ID}])
def test_live_run_never_opens_the_db(case_root, tmp_path, monkeypatch, holder):
    """I1: while a run holds the case, the console must not open case.duckdb at all."""
    make_case(case_root)
    opened = []

    def no_connect(*a, **k):
        opened.append(a)
        raise AssertionError("db.connect called while a run is live")

    monkeypatch.setattr(db, "connect", no_connect)
    api = Api(case_root, FakeRuns(tmp_path, holder_rec=holder))
    listing = get(api, "/api/cases").body
    assert [(c["id"], c["finding_count"], c["event_count"]) for c in listing] == [("case-a", 2, 3)]
    d = get(api, "/api/cases/case-a")
    assert d.status == 200 and d.body["finding_count"] == 2 and d.body["event_count"] == 3
    fl = get(api, "/api/cases/case-a/findings")
    assert fl.status == 200 and [f["id"] for f in fl.body] == ["F1", "F2"]
    for path in ("/api/cases/case-a/findings/F1", "/api/cases/case-a/timeline"):
        r = get(api, path)
        assert r.status == 503 and r.body == {"detail": BUSY}, path
    assert opened == []


def test_live_run_without_db_still_answers(case_root, tmp_path):
    make_case(case_root, with_db=False)
    api = Api(case_root, FakeRuns(tmp_path, is_live=True))
    assert get(api, "/api/cases/case-a/timeline").body["rows"] == []
    assert get(api, "/api/cases/case-a/findings/F1").status == 200


def _drop_column(case_dir, table, column):
    import duckdb
    con = duckdb.connect(str(case_dir / "_system" / "case.duckdb"))
    try:
        con.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
    finally:
        con.close()


def test_legacy_db_without_source_file(api, case_root):
    """I2: an events table from before source_file existed still serves timeline and finding detail."""
    case_dir = make_case(case_root)
    _drop_column(case_dir, "events", "source_file")
    tl = get(api, "/api/cases/case-a/timeline")
    assert tl.status == 200 and tl.body["total"] == 3
    assert all(r["source_file"] is None for r in tl.body["rows"])
    fd = get(api, "/api/cases/case-a/findings/F1")
    assert fd.status == 200 and [c["event_id"] for c in fd.body["cited_events"]] == [1, 2]
    assert all(c["source_file"] is None and c["exists"] for c in fd.body["cited_events"])


def test_unreadable_db_is_mapped(api, case_root):
    """I2: any other DuckDB error falls back (findings list) or is a JSON 503, never a 500."""
    import duckdb
    case_dir = make_case(case_root)
    con = duckdb.connect(str(case_dir / "_system" / "case.duckdb"))
    con.execute("DROP TABLE findings")
    con.close()
    fl = get(api, "/api/cases/case-a/findings")
    assert fl.status == 200 and [f["id"] for f in fl.body] == ["F1", "F2"]
    for path in ("/api/cases/case-a/findings/F1", "/api/cases/case-a/timeline"):
        r = get(api, path)
        assert r.status == 503, path
        assert r.body["detail"].startswith("the case database could not be read: "), r.body
        assert "\n" not in r.body["detail"] and len(r.body["detail"]) < 300
    d = get(api, "/api/cases/case-a")
    assert d.status == 200 and d.body["finding_count"] == 2


RUN_2 = "20261205T100000Z"


def test_agents_one_entry_per_run(api, case_root):
    """I3: the lead in two runs is two entries; each run's trail is reachable by run_id."""
    case_dir = make_case(case_root)
    add_agent_run(case_dir, RUN_2)
    ags = get(api, "/api/cases/case-a/agents").body
    assert [(a["name"], a["run_id"]) for a in ags] == [("lead", RUN_2), ("lead", RUN_ID)]
    assert [a["model"] for a in ags] == ["fake-model-2", "fake-model"]
    assert all(a["status"] == "done" for a in ags)
    old = get(api, "/api/cases/case-a/agents/lead/trail", run_id=RUN_ID).body
    new = get(api, "/api/cases/case-a/agents/lead/trail", run_id=RUN_2).body
    assert len(old["entries"]) == 8 and old["entries"][0]["text"] == "Looking for lsass."
    assert [e["text"] for e in new["entries"]] == ["Second run thought."]
    assert get(api, "/api/cases/case-a/agents/lead/trail").body == new


def test_new_live_run_without_records_shows_no_stale_state(case_root, tmp_path):
    """M5: a console-started run that has not written yet must not show the previous run as live."""
    make_case(case_root, finished=False)
    fresh = "20261209T000000Z"
    api = Api(case_root, FakeRuns(tmp_path, holder_rec={"pid": 1, "run_id": fresh}))
    d = get(api, "/api/cases/case-a").body
    assert d["status"] == "running" and d["run_id"] == fresh and d["runs"] == [fresh, RUN_ID]
    assert all(p["status"] == "not_started" for p in d["phases"]) and d["phase"] is None
    assert d["agents_active"] == 0 and d["tools_running"] == 0
    assert d["started"] is None and d["elapsed_s"] is None
    assert get(api, "/api/cases/case-a/steps").body == []
    assert [a["status"] for a in get(api, "/api/cases/case-a/agents").body] == ["stopped"]

    # a registry child (no run_id yet) keeps the old behaviour: the latest run is shown live
    api = Api(case_root, FakeRuns(tmp_path, is_live=True))
    d = get(api, "/api/cases/case-a").body
    assert d["run_id"] == RUN_ID and d["runs"] == [RUN_ID] and d["agents_active"] == 1


def _snapshot(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        st = p.stat()
        out[str(p.relative_to(root))] = (p.is_dir(), st.st_size if p.is_file() else 0, st.st_mtime_ns)
    st = root.stat()
    out["."] = (True, 0, st.st_mtime_ns)
    return out


def test_get_endpoints_never_write(api, case_root):
    """M7: no GET endpoint creates, changes or touches anything under a case folder."""
    make_case(case_root, "done-case")
    make_case(case_root, "open-case", finished=False)
    before = _snapshot(case_root)
    assert get(api, "/api/cases").status == 200
    for cid in ("done-case", "open-case"):
        base = f"/api/cases/{cid}"
        paths = [base] + [f"{base}/{s}" for s in ("activity", "evidence", "steps", "agents", "findings",
                                                     "timeline", "custody", "questions")]
        paths += [f"{base}/agents/lead/trail", f"{base}/findings/F1"]
        paths += [f"{base}/phase-logs/{p}" for p in ("identification", "preservation", "examination",
                                                     "analysis", "reporting")]
        for path in paths:
            assert get(api, path).status == 200, path
        r = get(api, f"{base}/files", path="00_brief/brief.md")
        assert r.status == 200 and r.file is not None
    assert _snapshot(case_root) == before
