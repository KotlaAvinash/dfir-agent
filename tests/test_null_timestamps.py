"""Unset timestamps (FILETIME 0 = 1601-01-01, Unix epoch 0) are no timestamp: ts_utc NULL, the
original kept as extra.ts_raw, and NULL timestamps sort last. Synthetic records only."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from dfir.parsers.dissect_windows import _utc, record_to_row
from dfir.store.loader import load_rows
from dfir.store.schema import open_store
from dfir.timestamps import is_unset_timestamp

UTC = timezone.utc


@pytest.mark.parametrize("dt", [
    datetime(1601, 1, 1), datetime(1601, 1, 1, tzinfo=UTC), datetime(1, 1, 1), datetime(1500, 6, 1),
    datetime(1970, 1, 1), datetime(1970, 1, 1, tzinfo=UTC),
    datetime(1970, 1, 1, 2, 0, tzinfo=timezone(timedelta(hours=2))),  # epoch 0 in another zone
])
def test_unset(dt):
    assert is_unset_timestamp(dt)


@pytest.mark.parametrize("dt", [
    datetime(1601, 1, 1, 0, 0, 1), datetime(1970, 1, 1, 0, 0, 1, tzinfo=UTC),
    datetime(1969, 12, 31, 23, 59, 59, tzinfo=UTC), datetime(2024, 3, 1, 10, 0, tzinfo=UTC),
])
def test_set(dt):
    assert not is_unset_timestamp(dt)


def test_utc_of_unset_is_none():
    assert _utc(datetime(1601, 1, 1)) == (None, None)
    assert _utc(datetime(2024, 3, 1, 10, 0))[0] == "2024-03-01T10:00:00+00:00"


@pytest.mark.parametrize("ts,raw", [
    (datetime(1601, 1, 1), "1601-01-01T00:00:00"),
    (datetime(1601, 1, 1, tzinfo=UTC), "1601-01-01T00:00:00+00:00"),
    (datetime(1970, 1, 1, tzinfo=UTC), "1970-01-01T00:00:00+00:00"),
    ("1601-01-01T00:00:00+00:00", "1601-01-01T00:00:00+00:00"),
])
def test_record_to_row_unset_ts(ts, raw):
    row = record_to_row({"ts": ts, "path": "C:/x/app.exe"}, "shimcache", "E001", "HOST")
    assert row["ts_utc"] is None and row["ts_source_tz"] is None
    assert row["extra"]["ts_raw"] == raw


def test_record_to_row_real_ts_unchanged():
    row = record_to_row({"ts": datetime(2024, 3, 1, 10, 0), "path": "C:/x/app.exe"}, "shimcache", "E001", "H")
    assert row["ts_utc"] == "2024-03-01T10:00:00+00:00" and "ts_raw" not in row["extra"]


def test_record_to_row_fallback_skips_unset_fields():
    rec = {"created": datetime(1601, 1, 1), "modified": datetime(2024, 3, 1, 10, 0), "path": "C:/a"}
    row = record_to_row(rec, "x", "E001", "H")
    assert row["ts_utc"] == "2024-03-01T10:00:00+00:00"
    only_unset = record_to_row({"created": datetime(1601, 1, 1), "path": "C:/a"}, "x", "E001", "H")
    assert only_unset["ts_utc"] is None and only_unset["extra"]["ts_raw"] == "1601-01-01T00:00:00"


def test_loader_nulls_unset_timestamps_from_any_parser(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    rows = tmp_path / "rows.jsonl"
    data = [
        {"kind": "event", "ts_utc": "1601-01-01T00:00:00Z", "message": "ft0"},
        {"kind": "event", "ts_utc": "1970-01-01T00:00:00+00:00", "message": "ep0", "extra": {"k": 1}},
        {"kind": "event", "ts_utc": "0001-01-01T00:00:00Z", "message": "min"},
        {"kind": "event", "ts_utc": "1970-01-01T00:00:01Z", "message": "ep1"},
        {"kind": "event", "ts_utc": "2024-03-01T10:00:00Z", "message": "real"},
    ]
    rows.write_text("\n".join(json.dumps(r) for r in data) + "\n", encoding="utf-8")
    assert load_rows(con, rows, "E1", "t") == 5
    got = {m: (ts, None if ex is None else json.loads(ex)) for m, ts, ex in con.execute(
        "SELECT message, strftime(ts_utc, '%Y-%m-%dT%H:%M:%S'), extra FROM events").fetchall()}
    assert got["ft0"] == (None, {"ts_raw": "1601-01-01T00:00:00Z"})
    assert got["ep0"] == (None, {"k": 1, "ts_raw": "1970-01-01T00:00:00+00:00"})
    assert got["min"][0] is None and got["min"][1]["ts_raw"] == "0001-01-01T00:00:00Z"
    assert got["ep1"] == ("1970-01-01T00:00:01", None)
    assert got["real"] == ("2024-03-01T10:00:00", None)
    order = [r[0] for r in con.execute("SELECT message FROM events ORDER BY ts_utc NULLS LAST, id").fetchall()]
    assert order[:2] == ["ep1", "real"]
    con.close()


def test_console_timeline_puts_null_timestamps_last(tmp_path):
    from dfir.console import db
    case = tmp_path / "case"
    (case / "_system").mkdir(parents=True)
    con = open_store(case / "_system" / "case.duckdb")
    for i, ts in enumerate([None, "2024-03-01T10:05:00Z", None, "2024-03-01T10:01:00Z"], start=1):
        con.execute("INSERT INTO events(id, ts_utc, artifact, message) VALUES (?, ?::TIMESTAMPTZ, 'a', ?)",
                    [i, ts, f"m{i}"])
    con.close()
    rows = db.timeline(case)["rows"]
    assert [r["event_id"] for r in rows] == [4, 2, 1, 3]
    assert rows[-1]["ts_utc"] == "" and rows[0]["ts_utc"].startswith("2024-03-01T10:01:00")
