import json

from dfir.store.loader import delete_rows, load_rows
from dfir.store.schema import open_store


def _write(path, rows):
    path.write_text("\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows))


def test_load_events_and_detection(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    rows = tmp_path / "rows.jsonl"
    _write(rows, [
        {"kind": "event", "ts_utc": "2024-03-01T10:00:00Z", "artifact": "prefetch",
         "message": "EVIL.EXE run", "raw_ref": "E001:prefetch:EVIL.EXE-1.pf"},
        {"kind": "detection", "rule_id": "r1", "rule_name": "Mimikatz", "severity": "high",
         "mitre": ["T1003"],
         "event": {"ts_utc": "2024-03-01T10:01:00Z", "artifact": "hayabusa", "message": "mimikatz",
                   "raw_ref": "E001:Security.evtx:4688#991"}},
    ])
    assert load_rows(con, rows, "E001", "test") == 2
    assert con.execute("select count(*) from detections").fetchone()[0] == 1
    ev_id = con.execute("select event_ids[1] from detections").fetchone()[0]
    assert con.execute(f"select artifact from events where id={ev_id}").fetchone()[0] == "hayabusa"
    assert con.execute("select evidence_id, parser from events limit 1").fetchone() == ("E001", "test")
    assert con.execute("select mitre[1], evidence_id, parser from detections").fetchone() == ("T1003", "E001", "test")


def test_timestamps_stored_utc(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    rows = tmp_path / "rows.jsonl"
    _write(rows, [
        {"kind": "event", "ts_utc": "2024-03-01T12:00:00+02:00", "message": "a"},
        {"kind": "event", "ts_utc": None, "message": "b"},
        {"kind": "event", "message": "c"},
        {"kind": "event", "ts_utc": "not a time", "message": "d", "extra": {"k": 1}},
    ])
    assert load_rows(con, rows, "E1", "t") == 4
    q = lambda m: con.execute(f"select strftime(ts_utc, '%Y-%m-%d %H:%M:%S') from events where message='{m}'").fetchone()[0]
    assert q("a") == "2024-03-01 10:00:00"
    assert q("b") is None and q("c") is None and q("d") is None
    ex = json.loads(con.execute("select extra from events where message='d'").fetchone()[0])
    assert ex == {"k": 1, "_ts_raw": "not a time"}
    assert con.execute("select count(*) from events where ts_utc >= TIMESTAMPTZ '2024-03-01 10:00:00+00'").fetchone()[0] == 1


def test_delete_rows_then_reload_no_duplicates(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    rows = tmp_path / "rows.jsonl"
    _write(rows, [
        {"kind": "event", "message": "x"},
        {"kind": "detection", "rule_id": "r", "mitre": [], "event": {"message": "y"}},
    ])
    load_rows(con, rows, "E1", "p1")
    load_rows(con, rows, "E1", "p2")
    delete_rows(con, "E1", "p1")
    load_rows(con, rows, "E1", "p1")
    assert con.execute("select count(*) from events").fetchone()[0] == 4
    assert con.execute("select count(*) from detections").fetchone()[0] == 2
    assert con.execute("select count(*) from events where parser='p1'").fetchone()[0] == 2
    delete_rows(con, "E1", "p1")
    assert con.execute("select count(*) from events").fetchone()[0] == 2
    assert con.execute("select count(*) from detections where parser='p1'").fetchone()[0] == 0


def test_user_column_unquoted_and_quoted(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    rows = tmp_path / "rows.jsonl"
    _write(rows, [{"kind": "event", "user": "bob", "pid": 42, "message": "m"}])
    load_rows(con, rows, "E1", "t")
    assert con.execute("select user from events").fetchone()[0] == "bob"
    assert con.execute('select "user" from events').fetchone()[0] == "bob"
    assert con.execute("select pid from events").fetchone()[0] == 42


def test_malformed_lines_skipped_and_counted(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    rows = tmp_path / "rows.jsonl"
    _write(rows, [{"kind": "event", "message": "ok1"}, "{not json", "", "[1,2]",
                  {"kind": "weird"}, {"kind": "event", "message": "ok2"}])
    stats = {}
    assert load_rows(con, rows, "E1", "t", stats=stats) == 2
    assert stats["skipped"] == 3
    assert con.execute("select count(*) from events").fetchone()[0] == 2


def test_failed_load_rolls_back(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    try:
        load_rows(con, tmp_path / "missing.jsonl", "E1", "t")
    except OSError:
        pass
    assert con.execute("select count(*) from events").fetchone()[0] == 0


def _big_rows(n):
    rows = []
    for i in range(n):
        if i % 500 == 0:
            rows.append({"kind": "detection", "rule_id": f"r{i}", "rule_name": "n", "severity": "low",
                         "mitre": ["T1"], "event": {"ts_utc": "2024-03-01T12:00:00+02:00", "message": f"d{i}",
                                                    "extra": {"i": i}}})
        else:
            rows.append({"kind": "event", "ts_utc": f"2024-03-01T10:{i % 60:02d}:00Z" if i % 7 else "bad",
                         "user": "u", "pid": i, "message": f"m{i}", "extra": {"i": i} if i % 3 else None})
    return rows


def _dump(con):
    ev = con.execute("select ts_utc::varchar, user, pid, message, extra::varchar from events order by message").fetchall()
    det = con.execute("select d.rule_id, d.mitre, e.message from detections d join events e on e.id=d.event_ids[1] order by 1").fetchall()
    return ev, det


def test_bulk_path_parity_and_malformed(tmp_path, monkeypatch):
    import dfir.store.loader as ld
    rows = _big_rows(10_001)
    big = tmp_path / "big.jsonl"
    _write(big, rows[:50] + ["{broken"] + rows[50:])
    assert ld._count_lines(big) > 10_000

    con_bulk = open_store(tmp_path / "bulk.duckdb")
    stats = {}
    calls = []
    orig = ld._stage_bulk
    monkeypatch.setattr(ld, "_stage_bulk", lambda *a: (calls.append(1), orig(*a))[1])
    assert load_rows(con_bulk, big, "E1", "t", stats=stats) == 10_001
    assert calls and stats["skipped"] == 1

    con_small = open_store(tmp_path / "small.duckdb")
    monkeypatch.setattr(ld, "BULK_THRESHOLD", 10**9)
    assert load_rows(con_small, big, "E1", "t") == 10_001
    assert _dump(con_bulk) == _dump(con_small)
    assert con_bulk.execute("select count(*) from detections").fetchone()[0] == 21


def test_load_rolls_back_mid_transaction(tmp_path, monkeypatch):
    import dfir.store.loader as ld
    con = open_store(tmp_path / "c.duckdb")
    rows = tmp_path / "rows.jsonl"
    _write(rows, [{"kind": "event", "message": "x"},
                  {"kind": "detection", "rule_id": "r", "mitre": [], "event": {"message": "y"}}])

    def boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(ld, "_insert_detections", boom)
    try:
        load_rows(con, rows, "E1", "t")
        assert False, "expected failure"
    except RuntimeError:
        pass
    assert con.execute("select count(*) from events").fetchone()[0] == 0
    assert con.execute("select count(*) from detections").fetchone()[0] == 0
    monkeypatch.undo()
    assert load_rows(con, rows, "E1", "t") == 2
    assert con.execute("select count(*) from detections").fetchone()[0] == 1


def test_unicode_line_separators_kept_both_paths(tmp_path, monkeypatch):
    import dfir.store.loader as ld
    msgs = ["a\u2028b", "c\u0085d", "e\u2029f"]
    f = tmp_path / "u.jsonl"
    f.write_text("\n".join(json.dumps({"kind": "event", "message": m}, ensure_ascii=False)
                           for m in msgs), encoding="utf-8", newline="\n")
    got = []
    for thr in (10**9, 0):
        monkeypatch.setattr(ld, "BULK_THRESHOLD", thr)
        con = open_store(tmp_path / f"u{thr}.duckdb")
        stats = {}
        assert load_rows(con, f, "E1", "t", stats=stats) == 3
        assert stats["skipped"] == 0
        got.append(sorted(r[0] for r in con.execute("select message from events").fetchall()))
    assert got[0] == got[1] == sorted(msgs)


def test_category_family_source_file_set(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    rows = tmp_path / "rows.jsonl"
    _write(rows, [
        {"kind": "event", "artifact": "prefetch", "message": "a", "source_file": "C:/x.pf"},
        {"kind": "event", "artifact": "browser.history", "message": "b"},
        {"kind": "event", "artifact": "weird", "message": "c"},
        {"kind": "detection", "rule_id": "r", "rule_name": "R", "severity": "low",
         "event": {"artifact": "hayabusa", "message": "d", "source_file": "C:/Security.evtx"}},
    ])
    load_rows(con, rows, "E1", "t")
    got = {r[0]: r[1:] for r in con.execute(
        "select message, category, family, source_file from events").fetchall()}
    assert got["a"] == ("execution", "execution_persistence", "C:/x.pf")
    assert got["b"] == ("browser", "browser", None)
    assert got["c"] == ("other", "other", None)
    assert got["d"][:2] == ("eventlogs", "eventlogs") and got["d"][2] == "C:/Security.evtx"


def test_open_store_adds_new_columns_to_old_db(tmp_path):
    import duckdb
    p = tmp_path / "old.duckdb"
    c = duckdb.connect(str(p))
    c.execute("CREATE SEQUENCE events_seq START 1")
    c.execute("CREATE TABLE events(id BIGINT DEFAULT nextval('events_seq'), ts_utc TIMESTAMPTZ, "
              "evidence_id VARCHAR, host VARCHAR, artifact VARCHAR, parser VARCHAR, event_type VARCHAR, "
              "user VARCHAR, process VARCHAR, pid BIGINT, parent_process VARCHAR, src_ip VARCHAR, "
              "dst_ip VARCHAR, object_path VARCHAR, action VARCHAR, message VARCHAR, extra JSON, "
              "raw_ref VARCHAR, ts_source_tz VARCHAR)")
    c.close()
    con = open_store(p)
    cols = {r[0] for r in con.execute("describe events").fetchall()}
    assert {"category", "family", "source_file"} <= cols
