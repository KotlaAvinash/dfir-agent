"""Generic CSV streaming and row helpers for tool output (synthetic data only)."""
from __future__ import annotations

from pathlib import Path

import pytest

from dfir.toolreg.csvrows import CsvReader, first_ts, image_path, make_row, parse_ts


def _write(tmp_path: Path, data: bytes) -> Path:
    d = tmp_path / "csv dir"
    d.mkdir(exist_ok=True)
    p = d / "out.csv"
    p.write_bytes(data)
    return p


def test_iter_csv_line_numbers_with_embedded_newlines(tmp_path):
    data = ("﻿A,B,C\r\n"
            "1,\"two\r\nlines\",x\r\n"
            "2,\"say \"\"hi\"\"\",y\r\n"
            "\r\n"
            "3,\"a\nb\nc\",z\r\n"
            "4,short\r\n"
            "5,last,w\r\n").encode("utf-8")
    r = CsvReader(_write(tmp_path, data))
    got = list(r)
    assert [line for line, _ in got] == [2, 4, 6, 10]
    assert got[0][1] == {"A": "1", "B": "two\r\nlines", "C": "x"}  # BOM gone, newline kept verbatim
    assert got[1][1]["B"] == 'say "hi"'
    assert got[2][1]["B"] == "a\nb\nc"
    assert got[3][1] == {"A": "5", "B": "last", "C": "w"}
    assert (r.rows, r.bad) == (4, 1)  # the short record is malformed and skipped


def test_iter_csv_invalid_utf8_and_big_field(tmp_path):
    big = "x" * (1 << 20)
    data = b"Name,Data\r\n" + b"bad\xff\xfe,ok\r\n" + f"big,{big}\r\n".encode() + b"dup,1\r\n"
    r = CsvReader(_write(tmp_path, data))
    got = list(r)
    assert got[0] == (2, {"Name": "bad��", "Data": "ok"})
    assert got[1][0] == 3 and got[1][1]["Data"] == big
    assert (r.rows, r.bad) == (3, 0)


def test_iter_csv_duplicate_and_empty_headers_kept_apart(tmp_path):
    r = CsvReader(_write(tmp_path, b"A,A,\r\n1,2,3\r\n"))
    assert list(r) == [(2, {"A": "1", "A_2": "2", "col3": "3"})]


def test_iter_csv_empty_and_missing_file(tmp_path):
    r = CsvReader(_write(tmp_path, b""))
    assert list(r) == [] and (r.rows, r.bad) == (0, 0)
    r = CsvReader(tmp_path / "nope.csv")
    with pytest.raises(OSError):
        list(r)


@pytest.mark.parametrize("value,want", [
    ("2026-01-02 03:04:05.1234567", "2026-01-02T03:04:05.123456+00:00"),
    ("2026-01-02 03:04:05", "2026-01-02T03:04:05+00:00"),
    ("2026-01-02T03:04:05Z", "2026-01-02T03:04:05+00:00"),
    ("2026-01-02T03:04:05.5Z", "2026-01-02T03:04:05.500000+00:00"),
    ("2026-01-02T03:04:05", "2026-01-02T03:04:05+00:00"),
    ("2026-01-02T05:04:05+02:00", "2026-01-02T03:04:05+00:00"),
    ("  2026-01-02 03:04:05  ", "2026-01-02T03:04:05+00:00"),
    ("", None), ("   ", None), ("not a date", None), ("2026-13-02 03:04:05", None), (None, None),
])
def test_parse_ts_variants(value, want):
    assert parse_ts(value) == want


def test_make_row_shape(tmp_path):
    formula = "=cmd|' /C calc'!A0"
    rec = {"ExecutableName": "TOOL.EXE", "Cmd": formula, "Empty": "", "RunCount": "3",
           "Multi": "a\r\nb"}
    row = make_row(evidence_id="E001", host="HOST1", tool="PECmd", artifact="prefetch",
                   csv_rel="03_parsed/L/ez/PECmd/C/pecmd.csv", line=7, rec=rec,
                   ts="2026-01-02T03:04:05+00:00", process="TOOL.EXE", pid="12")
    assert set(row) == {"kind", "ts_utc", "ts_source_tz", "host", "artifact", "event_type", "user",
                        "process", "pid", "parent_process", "src_ip", "dst_ip", "object_path", "action",
                        "message", "extra", "raw_ref", "source_file"}
    assert row["kind"] == "event" and row["ts_utc"] == "2026-01-02T03:04:05+00:00"
    assert row["ts_source_tz"] == "UTC" and row["host"] == "HOST1"
    assert row["artifact"] == row["event_type"] == "prefetch"
    assert row["process"] == "TOOL.EXE" and row["pid"] == 12
    assert row["raw_ref"] == "E001:ez:PECmd:03_parsed/L/ez/PECmd/C/pecmd.csv#L7"
    assert row["extra"] == {"tool": "PECmd", "csv": "03_parsed/L/ez/PECmd/C/pecmd.csv", "line": 7,
                            "ExecutableName": "TOOL.EXE", "Cmd": formula, "RunCount": "3",
                            "Multi": "a\r\nb"}
    assert row["extra"]["Cmd"] == formula  # formula-looking values are kept verbatim
    assert row["message"] == f"prefetch: ExecutableName=TOOL.EXE Cmd={formula} RunCount=3 Multi=a\r\nb"
    assert row["source_file"] == "03_parsed/L/ez/PECmd/C/pecmd.csv"
    no_ts = make_row(evidence_id="E", host="", tool="T", artifact="a", csv_rel="x.csv", line=2,
                     rec={"tool": "col value"}, ts=None, event_type="exec", message="m",
                     ref_prefix="tools", pid="nope")
    assert no_ts["ts_utc"] is None and no_ts["ts_source_tz"] is None and no_ts["pid"] is None
    assert no_ts["event_type"] == "exec" and no_ts["message"] == "m"
    assert no_ts["raw_ref"] == "E:tools:T:x.csv#L2"
    assert no_ts["extra"]["tool"] == "T" and no_ts["extra"]["tool_col"] == "col value"


def test_image_path_spaces_and_mixed_separators():
    ex = r"F:\dfir agent\cases\My Case\02_extracted\E001 label"
    assert image_path(ex + r"\C\Windows\Prefetch\CALC.EXE-1.pf", ex) == r"C:\Windows\Prefetch\CALC.EXE-1.pf"
    mixed = "f:/DFIR AGENT/cases/my case\\02_extracted/e001 LABEL/c/Program Files/App x/a b.exe"
    assert image_path(mixed, ex) == r"C:\Program Files\App x\a b.exe"
    assert image_path("\\\\?\\" + ex + r"\D\data\x.txt", ex) == r"D:\data\x.txt"
    assert image_path(ex + "\\C", ex) == "C:\\"
    from pathlib import Path
    assert image_path(ex + r"\C\x.pf", Path(ex)) == r"C:\x.pf"  # a Path works too
    # outside the extract folder, or not a drive folder under it: unchanged
    assert image_path(r"C:\Windows\Prefetch\X.pf", ex) == r"C:\Windows\Prefetch\X.pf"
    assert image_path(ex + r"\_index.csv", ex) == ex + r"\_index.csv"
    assert image_path(r"F:\dfir agent\cases\My Case\02_extracted\E001 labelX\C\a", ex).endswith("labelX\\C\\a")
    assert image_path(r"\VOLUME{0000}\TEMP\A.EXE", ex) == r"\VOLUME{0000}\TEMP\A.EXE"
    assert image_path("", ex) is None and image_path(None, ex) is None
    assert image_path("x", None) == "x"


def test_make_row_object_path_in_image_raw_kept_in_extra():
    ex = r"F:\case dir\02_extracted\L"
    raw = ex + r"\C\Windows\Prefetch\A.EXE-1.pf"
    row = make_row(evidence_id="E", host="", tool="PECmd", artifact="prefetch", csv_rel="x.csv", line=2,
                   rec={"SourceFilename": raw}, ts=None, object_path=raw, extract_dir=ex)
    assert row["object_path"] == r"C:\Windows\Prefetch\A.EXE-1.pf"
    assert row["extra"]["SourceFilename"] == raw


def test_first_ts_returns_the_column_used():
    rec = {"A": "", "B": "not a time", "C": "2026-01-02 03:04:05", "D": "2026-01-01 00:00:00"}
    assert first_ts(rec, "A", "B", "C", "D") == ("2026-01-02T03:04:05+00:00", "C")
    assert first_ts(rec, "D", "C") == ("2026-01-01T00:00:00+00:00", "D")
    assert first_ts(rec, "A", "missing") == (None, None)
    assert first_ts(rec) == (None, None)


def test_make_row_ts_from_records_a_fallback_column():
    def row(rec, **kw):
        return make_row(evidence_id="E", host="", tool="T", artifact="a", csv_rel="x.csv", line=2,
                        rec=rec, ts=None, ts_from=("First", "Second"), **kw)

    first = row({"First": "2026-01-01 00:00:00", "Second": "2026-02-02 00:00:00"})
    assert first["ts_utc"] == "2026-01-01T00:00:00+00:00" and "ts_column" not in first["extra"]
    second = row({"First": "", "Second": "2026-02-02 00:00:00"})
    assert second["ts_utc"] == "2026-02-02T00:00:00+00:00"
    assert second["extra"]["ts_column"] == "Second" and second["ts_source_tz"] == "UTC"
    # a CSV without the first-choice column: its first candidate column is not a fallback
    only = row({"Second": "2026-02-02 00:00:00"})
    assert only["ts_utc"] == "2026-02-02T00:00:00+00:00" and "ts_column" not in only["extra"]
    none = row({"First": "", "Second": ""})
    assert none["ts_utc"] is None and "ts_column" not in none["extra"]
    # a tool column called ts_column is kept apart from the provenance key
    clash = row({"First": "", "Second": "2026-02-02 00:00:00", "ts_column": "x"})
    assert clash["extra"]["ts_column"] == "Second" and clash["extra"]["ts_column_col"] == "x"
    with pytest.raises(ValueError):
        make_row(evidence_id="E", host="", tool="T", artifact="a", csv_rel="x.csv", line=2, rec={},
                 ts="2026-01-01T00:00:00+00:00", ts_from=("First",))


def test_make_row_message_first_8_columns():
    rec = {f"c{i}": str(i) for i in range(12)}
    row = make_row(evidence_id="E", host="", tool="T", artifact="art", csv_rel="x.csv", line=2,
                   rec=rec, ts=None)
    assert row["message"] == "art: " + " ".join(f"c{i}={i}" for i in range(8))
