import csv
import json
from pathlib import Path

import pytest

from dfir.case import Case
from dfir.export import parsed
from dfir.export.parsed import (categorise, export_detections, export_parsed, export_timeline,
                                write_parsed_index)
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.settings import Settings
from dfir.store.schema import open_store


def _settings():
    return Settings(workers=1, tools={})


def test_categorise_prefix_longest_wins():
    s = _settings()
    s.artifact_categories = {"browser": "browser", "browser.history": "web_history", "evtx": "eventlogs"}
    assert categorise("browser.history", s) == ("web_history", "other")
    assert categorise("browser.cookies", s) == ("browser", "browser")
    assert categorise("evtx", s) == ("eventlogs", "eventlogs")
    assert categorise("evtxx", s) == ("other", "other")  # prefix is on '.'-separated names


def test_categorise_unknown_is_other():
    assert categorise("nonsense", _settings()) == ("other", "other")
    assert categorise(None, _settings()) == ("other", "other")


def test_categorise_defaults():
    s = _settings()
    assert categorise("amcache.applications", s) == ("execution", "execution_persistence")
    assert categorise("runkeys", s) == ("persistence", "execution_persistence")
    assert categorise("hayabusa", s) == ("eventlogs", "eventlogs")
    assert categorise("mft", s) == ("filesystem", "filesystem")


@pytest.fixture
def env(tmp_path):
    case = Case.at(tmp_path / "case")
    con = open_store(case.db_path)
    manifest = Manifest([EvidenceItem("E001", Path("a.E01"), label="E001_WS01", host="WS01"),
                         EvidenceItem("E002", Path("b.E01"), label="E002_SRV")])
    yield case, con, manifest
    con.close()


def _ins(con, evidence_id="E001", artifact="prefetch", category="execution", ts="2024-03-01T10:00:00Z",
         host="WS01", message="m", extra=None, raw_ref="r", source_file=None, parser="dissect_windows"):
    con.execute(
        "INSERT INTO events(ts_utc, evidence_id, host, artifact, parser, event_type, message, extra, "
        "raw_ref, category, family, source_file) VALUES (?::TIMESTAMPTZ,?,?,?,?,?,?,?::JSON,?,?,?,?)",
        [ts, evidence_id, host, artifact, parser, artifact, message,
         None if extra is None else json.dumps(extra), raw_ref, category, "fam", source_file])


def _read(p):
    with open(p, encoding="utf-8-sig", newline="") as fh:
        return list(csv.reader(fh))


def test_one_csv_per_artifact_under_label_and_category(env):
    case, con, man = env
    _ins(con)
    _ins(con, artifact="runkeys", category="persistence")
    _ins(con, evidence_id="E002", artifact="prefetch")
    out = export_parsed(con, case, man, _settings())
    rel = sorted(Path(o.path).relative_to(case.parsed_dir).as_posix() for o in out)
    assert rel == ["E001_WS01/execution/prefetch.csv", "E001_WS01/persistence/runkeys.csv",
                   "E002_SRV/execution/prefetch.csv"]
    assert all(o.format == "csv" and o.rows == 1 and o.sha256 for o in out)


def test_evtx_split_by_channel(env):
    case, con, man = env
    _ins(con, artifact="evtx", category="eventlogs", extra={"Channel": "Microsoft-Windows-Sysmon/Operational"})
    _ins(con, artifact="evtx", category="eventlogs", extra={"Channel": "Security"})
    _ins(con, artifact="evtx", category="eventlogs", extra={"Channel": "Security"})
    _ins(con, artifact="evtx", category="eventlogs", extra={"x": 1})
    out = export_parsed(con, case, man, _settings())
    names = {Path(o.path).name: o.rows for o in out}
    assert names == {"evtx_Microsoft-Windows-Sysmon_Operational.csv": 1, "evtx_Security.csv": 2,
                     "evtx_unknown.csv": 1}


def test_extra_keys_flattened_and_capped_at_200(env):
    case, con, man = env
    _ins(con, extra={f"k{i:03d}": i for i in range(205)} | {"nested": {"a": 1}})
    out = export_parsed(con, case, man, _settings())
    rows = _read(out[0].path)
    hdr = rows[0]
    fixed = ["ts_utc", "host", "user", "event_type", "process", "pid", "parent_process", "src_ip",
             "dst_ip", "object_path", "action", "message"]
    assert hdr[:12] == fixed
    assert hdr[12:14] == ["k000", "k001"]
    assert hdr[-3:] == ["extra", "raw_ref", "source_file"]
    assert len(hdr) == 12 + 200 + 3
    rest = json.loads(rows[1][hdr.index("extra")])
    assert set(rest) == {f"k{i:03d}" for i in range(200, 205)} | {"nested"}


def test_small_extra_keeps_values_and_has_no_extra_column(env):
    case, con, man = env
    _ins(con, extra={"a": "x", "n": {"q": 1}})
    out = export_parsed(con, case, man, _settings())
    hdr, row = _read(out[0].path)
    assert "extra" not in hdr
    assert row[hdr.index("a")] == "x" and json.loads(row[hdr.index("n")]) == {"q": 1}


def test_bom_and_column_order(env):
    case, con, man = env
    _ins(con, extra={"a": 1}, source_file="C:/x.evtx")
    out = export_parsed(con, case, man, _settings())
    assert Path(out[0].path).read_bytes().startswith(b"\xef\xbb\xbf")
    hdr, row = _read(out[0].path)
    assert hdr[0] == "ts_utc" and hdr[-2:] == ["raw_ref", "source_file"]
    assert row[0].startswith("2024-03-01T10:00:00") and row[-1] == "C:/x.evtx"


def test_extra_key_colliding_with_fixed_column_is_kept(env):
    case, con, man = env
    _ins(con, message="real", extra={"message": "from-extra"})
    hdr, row = _read(export_parsed(con, case, man, _settings())[0].path)
    assert len(set(hdr)) == len(hdr)
    assert row[hdr.index("message")] == "real" and "from-extra" in row


def test_parsed_keeps_raw_values_other_csvs_escape_formulas(env):
    case, con, man = env
    _ins(con, message="=cmd|' /c calc'!A1", extra={"f": "@SUM(1)"})
    hdr, row = _read(export_parsed(con, case, man, _settings())[0].path)
    assert row[hdr.index("message")] == "=cmd|' /c calc'!A1"
    assert row[hdr.index("f")] == "@SUM(1)"
    export_timeline(con, case, man)
    assert _read(case.timeline_dir / "super-timeline.csv")[1][8].startswith("'=")


def test_timeline_excludes_events_a_detection_represents(env):
    case, con, man = env
    _ins(con, message="plain", ts="2024-03-01T10:00:00Z")
    _ins(con, artifact="hayabusa", category="eventlogs", message="detected", parser="hayabusa")
    eid = con.execute("select max(id) from events").fetchone()[0]
    con.execute("INSERT INTO detections(rule_id, rule_name, severity, mitre, event_ids, evidence_id, parser) "
                "VALUES ('r1','R','high',['T1'],[?],'E001','hayabusa')", [eid])
    out = export_timeline(con, case, man)
    assert [r[8] for r in _read(case.timeline_dir / "super-timeline.csv")[1:]] == ["plain"]
    assert {Path(o.path).name: o.rows for o in out} == {"super-timeline.csv": 1, "WS01.csv": 1}


def test_rows_in_csv_equal_rows_in_db(env):
    case, con, man = env
    for i in range(25):
        _ins(con, ts=f"2024-03-01T10:{i:02d}:00Z", message=f"m{i}")
    _ins(con, ts=None, message="nots")
    out = export_parsed(con, case, man, _settings())
    rows = _read(out[0].path)[1:]
    assert len(rows) == 26 == out[0].rows
    assert rows[-1][0] == "" and rows[0][0] < rows[1][0]  # NULL ts last


def test_failure_leaves_no_partial_csv(env, monkeypatch):
    case, con, man = env
    for i in range(6):
        _ins(con, message=f"m{i}")
    monkeypatch.setattr(parsed, "_BATCH", 2)
    calls = {"n": 0}
    real = parsed._cell

    def boom(v):
        calls["n"] += 1
        if calls["n"] > 50:
            raise RuntimeError("disk gremlin")
        return real(v)

    monkeypatch.setattr(parsed, "_cell", boom)
    with pytest.raises(RuntimeError):
        export_parsed(con, case, man, _settings())
    left = [p for p in case.parsed_dir.rglob("*") if p.is_file()]
    assert left == []


def test_timeline_sorted_and_by_host(env):
    case, con, man = env
    _ins(con, ts="2024-03-01T10:05:00Z", message="late")
    _ins(con, ts="2024-03-01T10:01:00Z", message="early", host="SRV")
    _ins(con, ts=None, message="skipme")
    _ins(con, evidence_id="E002", ts="2024-03-01T10:03:00Z", host=None, message="nohost")
    out = export_timeline(con, case, man)
    tl = case.timeline_dir / "super-timeline.csv"
    rows = _read(tl)
    assert rows[0] == ["ts_utc", "label", "host", "category", "artifact", "event_type", "user",
                       "process", "message", "raw_ref", "source_file"]
    assert [r[8] for r in rows[1:]] == ["early", "nohost", "late"]
    assert rows[1][1] == "E001_WS01" and rows[2][1] == "E002_SRV"
    by = {Path(o.path).name: o.rows for o in out}
    assert by == {"super-timeline.csv": 3, "SRV.csv": 1, "WS01.csv": 1, "unknown.csv": 1}
    assert (case.timeline_dir / "by-host" / "WS01.csv").is_file()


def test_detections_export(env):
    case, con, man = env
    _ins(con, artifact="hayabusa", category="eventlogs", message="Mimikatz | x", raw_ref="E001:Sec:1#9",
         parser="hayabusa")
    eid = con.execute("select max(id) from events").fetchone()[0]
    con.execute("INSERT INTO detections(rule_id, rule_name, severity, mitre, event_ids, evidence_id, parser) "
                "VALUES ('r1','Mimikatz','high',['T1003','T1059'],[?],'E001','hayabusa')", [eid])
    out = export_detections(con, case, man)
    assert [Path(o.path).relative_to(case.detections_dir).as_posix() for o in out] == \
        ["E001_WS01/hayabusa.csv"]
    hdr, row = _read(out[0].path)
    assert hdr == ["rule", "severity", "mitre", "ts", "host", "message", "raw_ref"]
    assert row[:3] == ["Mimikatz", "high", "T1003;T1059"] and row[6] == "E001:Sec:1#9"


def test_parsed_index_lists_every_file(env):
    case, con, man = env
    _ins(con)
    _ins(con, evidence_id="E002", artifact="runkeys", category="persistence")
    files = export_parsed(con, case, man, _settings())
    idx = write_parsed_index(case, files)
    assert Path(idx.path) == case.parsed_dir / "_index.csv"
    rows = _read(idx.path)
    assert rows[0] == ["evidence_id", "label", "category", "artifact", "path", "rows", "sha256", "md5", "tool"]
    got = {(r[0], r[1], r[2], r[3], r[4], r[5], r[8]) for r in rows[1:]}
    assert got == {("E001", "E001_WS01", "execution", "prefetch", "E001_WS01/execution/prefetch.csv", "1",
                    "dissect_windows"),
                   ("E002", "E002_SRV", "persistence", "runkeys", "E002_SRV/persistence/runkeys.csv", "1",
                    "dissect_windows")}
    assert all(len(r[6]) == 64 for r in rows[1:])


def test_parsed_index_has_md5(env):
    import hashlib
    case, con, man = env
    _ins(con)
    files = export_parsed(con, case, man, _settings())
    idx = write_parsed_index(case, files)
    rows = _read(idx.path)
    assert rows[0][7] == "md5"
    for r in rows[1:]:
        assert r[7] == hashlib.md5((case.parsed_dir / r[4]).read_bytes()).hexdigest()


def test_hayabusa_events_only_in_detections(env):
    case, con, man = env
    _ins(con, artifact="hayabusa", category="eventlogs", parser="hayabusa")
    eid = con.execute("select max(id) from events").fetchone()[0]
    con.execute("INSERT INTO detections(rule_id, rule_name, severity, mitre, event_ids, evidence_id, parser) "
                "VALUES ('r','R','low',[],[?],'E001','hayabusa')", [eid])
    _ins(con, artifact="evtx", category="eventlogs", extra={"Channel": "Security"})
    out = export_parsed(con, case, man, _settings())
    assert [Path(o.path).name for o in out] == ["evtx_Security.csv"]
    assert len(export_detections(con, case, man)) == 1


def test_on_file_reports_committed_files_when_a_later_group_fails(env, monkeypatch):
    case, con, man = env
    _ins(con, artifact="prefetch")
    _ins(con, artifact="runkeys", category="persistence")
    seen = []
    real = parsed._write_group
    n = {"c": 0}

    def flaky(*a, **k):
        n["c"] += 1
        if n["c"] == 2:
            raise RuntimeError("second group fails")
        return real(*a, **k)

    monkeypatch.setattr(parsed, "_write_group", flaky)
    with pytest.raises(RuntimeError):
        export_parsed(con, case, man, _settings(), on_file=seen.append)
    on_disk = sorted(p.name for p in case.parsed_dir.rglob("*") if p.is_file())
    assert on_disk == [Path(o.path).name for o in seen] == ["prefetch.csv"]
    assert not list(case.parsed_dir.rglob("*.tmp"))


def test_timeline_commit_failure_aborts_the_rest_and_reports_committed(env, monkeypatch):
    case, con, man = env
    _ins(con, host="A")
    _ins(con, host="B")
    seen = []
    real = parsed.os.replace
    n = {"c": 0}

    def flaky(src, dst):
        n["c"] += 1
        if n["c"] == 2:
            raise OSError("locked")
        return real(src, dst)

    monkeypatch.setattr(parsed.os, "replace", flaky)
    with pytest.raises(OSError):
        export_timeline(con, case, man, on_file=seen.append)
    assert not list(case.timeline_dir.rglob("*.tmp"))
    on_disk = sorted(p.name for p in case.timeline_dir.rglob("*.csv"))
    assert on_disk == sorted(Path(o.path).name for o in seen) == ["super-timeline.csv"]


def test_prune_stale_exports_removes_unwritten_csvs_only(tmp_path):
    from dfir.activity import describe_file
    from dfir.export.parsed import prune_stale_exports
    case = Case.at(tmp_path / "case")
    keep = case.parsed_dir / "L" / "other" / "keep.csv"
    stale = case.parsed_dir / "L" / "other" / "gone.csv"
    stale_det = case.detections_dir / "L" / "hayabusa.csv"
    stale_tl = case.timeline_dir / "by-host" / "oldhost.csv"
    note = case.parsed_dir / "L" / "other" / "notes.txt"
    for p in (keep, stale, stale_det, stale_tl, note):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x", encoding="utf-8")
    import os, stat
    os.chmod(stale, stat.S_IREAD)
    removed = prune_stale_exports(case, [describe_file(keep, "csv")])
    assert sorted(Path(r).name for r in removed) == ["gone.csv", "hayabusa.csv", "oldhost.csv"]
    assert keep.exists() and note.exists()
    assert not stale.exists() and not stale_det.exists() and not stale_tl.exists()
    assert not stale_det.parent.exists()  # emptied folder is tidied


def test_prune_keeps_raw_tool_outputs(tmp_path):
    from dfir.export.parsed import prune_stale_exports
    case = Case.at(tmp_path / "case dir")
    ez = case.parsed_dir / "E001 label" / "ez" / "PECmd" / "C" / "pecmd.csv"
    tools = case.parsed_dir / "E001 label" / "tools" / "capa" / "out.csv"
    upper = case.parsed_dir / "L2" / "EZ" / "RECmd" / "batch.csv"
    stale = case.parsed_dir / "E001 label" / "execution" / "gone.csv"
    top_ez = case.parsed_dir / "ez" / "loose.csv"  # not under a label: an ordinary stale export
    for p in (ez, tools, upper, stale, top_ez):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x", encoding="utf-8")
    removed = prune_stale_exports(case, [])
    assert sorted(Path(r).name for r in removed) == ["gone.csv", "loose.csv"]
    assert ez.exists() and tools.exists() and upper.exists()


def test_parsed_index_rewritten_when_empty(tmp_path):
    case = Case.at(tmp_path / "case")
    (case.parsed_dir / "_index.csv").write_text("evidence_id\nE001\n", encoding="utf-8")
    write_parsed_index(case, [])
    lines = (case.parsed_dir / "_index.csv").read_text(encoding="utf-8-sig").splitlines()
    assert lines == ["evidence_id,label,category,artifact,path,rows,sha256,md5,tool"]


def test_timeline_many_hosts_never_holds_many_handles(env, monkeypatch):
    case, con, man = env
    for i in range(30):
        _ins(con, ts=f"2024-03-01T10:{i:02d}:00Z", message=f"m{i}", host=f"H{i % 10:02d}")
    open_now, peak = set(), [0]
    real_init, real_close = parsed._AtomicCsv.__init__, parsed._AtomicCsv.close

    def init(self, *a, **k):
        real_init(self, *a, **k)
        open_now.add(id(self))
        peak[0] = max(peak[0], len(open_now))

    def close(self):
        open_now.discard(id(self))
        real_close(self)

    monkeypatch.setattr(parsed._AtomicCsv, "__init__", init)
    monkeypatch.setattr(parsed._AtomicCsv, "close", close)
    out = export_timeline(con, case, man)
    assert peak[0] <= 2  # the super-timeline is closed before the by-host pass; one host at a time
    hosts = {Path(o.path).name: o.rows for o in out if Path(o.path).parent.name == "by-host"}
    assert hosts == {f"H{i:02d}.csv": 3 for i in range(10)}
    rows = _read(case.timeline_dir / "by-host" / "H03.csv")
    assert [r[0] for r in rows[1:]] == sorted(r[0] for r in rows[1:])


def test_memory_and_pcap_categories():
    assert categorise("memory.pslist") == ("memory", "memory")
    assert categorise("pcap.flow") == ("network", "network")
