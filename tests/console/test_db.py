"""Read-only database queries for the console."""
from __future__ import annotations

import re
import subprocess
import sys
import time

import pytest

from dfir.console import db
from dfir.console.db import BadParam, DbBusy
from dfir.console.index import ActivityIndex

from .conftest import VERIFY_NOTE_2, make_case

TS_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$")
FINDING_KEYS = {"id", "title", "severity", "status", "agent", "mitre", "event_ids", "summary", "reason",
                "recorded_ts", "confidence"}


def _records(case_dir):
    idx = ActivityIndex(case_dir / "logs" / "activity.jsonl")
    idx.refresh()
    return idx.records()


def test_findings_shape(case_root):
    case = make_case(case_root)
    recs = _records(case)
    out = db.findings(case, recs)
    assert [f["id"] for f in out] == ["F1", "F2"]
    f1, f2 = out
    assert set(f1) == FINDING_KEYS
    assert f1["status"] == "verified" and f1["reason"] is None
    assert f2["status"] == "rejected" and f2["reason"] == VERIFY_NOTE_2
    assert f1["summary"] == "Procdump read lsass memory on WS01."
    assert f1["mitre"] == ["T1003.001"] and f2["mitre"] == []
    assert f1["event_ids"] == [1, 2] and f2["event_ids"] == [3, 999]
    assert f1["confidence"] == "high"
    expected = next(r["ts_start"] for r in recs if r["kind"] == "finding_recorded"
                    and r["details"]["finding_id"] == 1)
    assert f1["recorded_ts"] == expected


def test_counts(case_root):
    case = make_case(case_root)
    assert db.counts(case) == (3, 2)
    assert db.counts(case) == (3, 2)  # cached path


def test_parse_finding_id():
    assert db.parse_finding_id("F2") == 2
    assert db.parse_finding_id("f2") == 2
    assert db.parse_finding_id("2") == 2
    for bad in ("FF2", "F", "x", "", "F-1", "F2x"):
        assert db.parse_finding_id(bad) is None


def test_finding_detail_missing_event(case_root):
    case = make_case(case_root)
    recs = _records(case)
    d = db.finding_detail(case, recs, "F2")
    assert d["id"] == "F2"
    ev = d["cited_events"]
    assert [e["event_id"] for e in ev] == [3, 999]
    assert ev[0]["exists"] is True and ev[0]["host"] == "WS02" and TS_RE.match(ev[0]["ts_utc"])
    assert ev[1] == {"event_id": 999, "ts_utc": "", "host": None, "user": None, "artifact": "",
                     "event_type": None, "message": "", "raw_ref": "missing:999", "source_file": None,
                     "exists": False}
    assert db.finding_detail(case, recs, "2") == d
    for bad in ("FF2", "F", "x", "F99", "F" + "9" * 30, "9" * 41):
        assert db.finding_detail(case, recs, bad) is None
    assert db.parse_finding_id("F" + "9" * 30) is None


def test_timeline_filters(case_root):
    case = make_case(case_root)
    t = db.timeline(case, q="LSASS")
    assert t["total"] == 1 and t["rows"][0]["event_id"] == 1
    assert db.timeline(case, q="%")["total"] == 0
    # "_" is literal: only event 1 (process_create) contains an underscore, not every non-empty row
    assert [r["event_id"] for r in db.timeline(case, q="_")["rows"]] == [1]
    assert db.timeline(case, host="WS02")["total"] == 1
    assert db.timeline(case, from_="2030-01-01T00:00:00Z")["total"] == 0
    assert db.timeline(case, from_="2026-12-02T10:01:00Z", to="2026-12-02T10:01:00")["total"] == 1
    with pytest.raises(BadParam):
        db.timeline(case, from_="garbage")
    with pytest.raises(BadParam):
        db.timeline(case, to="garbage")
    p = db.timeline(case, page_size=2)
    assert len(p["rows"]) == 2 and p["total"] == 3 and p["page"] == 1 and p["page_size"] == 2
    p2 = db.timeline(case, page=2, page_size=2)
    assert [r["event_id"] for r in p2["rows"]] == [3]
    assert db.timeline(case, page=-5, page_size=0)["page"] == 1  # clamped, no negative OFFSET
    allrows = db.timeline(case)["rows"]
    assert [r["event_id"] for r in allrows] == [1, 2, 3]
    cited = {r["event_id"]: r["cited_by"] for r in allrows}
    assert cited[1] == ["F1"] and cited[2] == ["F1"] and cited[3] == ["F2"]
    for r in allrows:
        assert TS_RE.match(r["ts_utc"]), r["ts_utc"]
    assert allrows[0]["ts_utc"].startswith("2026-12-02T10:00:00")


def test_no_db(case_root):
    case = make_case(case_root, with_db=False)
    assert db.findings(case, _records(case)) == []
    t = db.timeline(case)
    assert t["total"] == 0 and t["rows"] == []
    assert db.counts(case) is None
    assert db.finding_detail(case, _records(case), "F1") is None


def test_busy_db_raises_dbbusy(case_root):
    case = make_case(case_root)
    dbfile = case / "_system" / "case.duckdb"
    code = ("import duckdb,sys,time\n"
            "c=duckdb.connect(sys.argv[1])\n"
            "print('ready',flush=True)\n"
            "time.sleep(60)\n")
    proc = subprocess.Popen([sys.executable, "-c", code, str(dbfile)], stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == "ready"
        time.sleep(0.2)
        try:
            db.findings(case, _records(case))
        except DbBusy:
            return
        pytest.skip("platform allows a read-only open while another process holds the write lock")
    finally:
        proc.kill()
        proc.wait()
