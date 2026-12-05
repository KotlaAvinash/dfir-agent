import gzip
import json
import tracemalloc

import pytest

from dfir.logs.reader import LogTooLarge, Record, Skip, iter_records, read_sample

CAP = 1 << 20


def recs(path, fmt, **kw):
    kw.setdefault("max_json_array_bytes", CAP)
    return list(iter_records(path, fmt, **kw))


def test_jsonl_flattened(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text('{"a": 1, "b": {"c": "x", "d": {"e": true}}}\n{"a": 2}\n', encoding="utf-8")
    r = recs(p, "jsonl")
    assert isinstance(r[0], Record)
    assert r[0].fields == {"a": "1", "b.c": "x", "b.d.e": "true"}
    assert r[0].line_no == 1 and r[1].line_no == 2


def test_json_array_and_records_wrapper(tmp_path):
    p = tmp_path / "a.json"
    p.write_text('[{"x": 1}, {"x": 2}]', encoding="utf-8")
    assert [r.fields["x"] for r in recs(p, "json_array")] == ["1", "2"]
    q = tmp_path / "b.json"
    q.write_text('{"Records": [{"eventName": "A"}, {"eventName": "B"}]}', encoding="utf-8")
    assert [r.fields["eventName"] for r in recs(q, "json_array")] == ["A", "B"]


def test_json_array_over_cap_raises(tmp_path):
    p = tmp_path / "big.json"
    p.write_text(json.dumps([{"k": "v" * 50}] * 100), encoding="utf-8")
    with pytest.raises(LogTooLarge):
        recs(p, "json_array", max_json_array_bytes=1000)


def test_csv_quoted_newline(tmp_path):
    p = tmp_path / "a.csv"
    p.write_bytes(b'time,msg\n1,"hello\nworld"\n2,plain\n')
    r = recs(p, "csv")
    assert r[0].fields == {"time": "1", "msg": "hello\nworld"}
    assert r[1].fields["msg"] == "plain"


def test_tsv(tmp_path):
    p = tmp_path / "a.tsv"
    p.write_text("a\tb\n1\t2\n", encoding="utf-8")
    assert recs(p, "tsv")[0].fields == {"a": "1", "b": "2"}


def test_semicolon_csv_sniffed(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("a;b;c\n1;2;3\n4;5;6\n", encoding="utf-8")
    assert recs(p, "csv")[1].fields == {"a": "4", "b": "5", "c": "6"}


def test_pipe_delimited_sniffed(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("a|b|c\n1|2|3\n4|5|6\n", encoding="utf-8")
    assert recs(p, "csv")[0].fields == {"a": "1", "b": "2", "c": "3"}


def test_w3c(tmp_path):
    p = tmp_path / "ex.log"
    p.write_text("#Software: IIS\n#Version: 1.0\n#Fields: date time c-ip cs-uri-stem\n"
                 "2021-01-01 10:00:00 1.2.3.4 /a\n2021-01-01 10:00:01 5.6.7.8 /b\n", encoding="utf-8")
    r = recs(p, "w3c")
    assert len(r) == 2
    assert r[0].fields == {"date": "2021-01-01", "time": "10:00:00", "c-ip": "1.2.3.4", "cs-uri-stem": "/a"}


def test_syslog_3164_and_5424(tmp_path):
    p = tmp_path / "syslog"
    p.write_text("Mar  4 10:00:01 host1 sshd[123]: Failed password for root\n"
                 "Mar  4 10:00:02 host1 cron: job done\n"
                 "<34>1 2021-03-04T10:00:00Z host2 su 77 ID47 - 'su root' failed\n", encoding="utf-8")
    r = recs(p, "syslog")
    assert r[0].fields == {"timestamp": "Mar  4 10:00:01", "host": "host1", "program": "sshd",
                           "pid": "123", "message": "Failed password for root"}
    assert r[1].fields["program"] == "cron" and r[1].fields["pid"] == ""
    assert r[2].fields["timestamp"] == "2021-03-04T10:00:00Z"
    assert r[2].fields["host"] == "host2" and r[2].fields["program"] == "su"
    assert r[2].fields["pid"] == "77"
    assert "failed" in r[2].fields["message"]


def test_regex_named_groups(tmp_path):
    p = tmp_path / "a.log"
    p.write_text("10:00 ERROR boom\n10:01 INFO fine\nnot matching\n", encoding="utf-8")
    r = recs(p, "regex", line_regex=r"^(?P<t>\d\d:\d\d) (?P<lvl>\w+) (?P<msg>.*)$")
    assert r[0].fields == {"t": "10:00", "lvl": "ERROR", "msg": "boom"}
    assert isinstance(r[2], Skip) and r[2].line_no == 3


def test_cef(tmp_path):
    p = tmp_path / "a.cef"
    p.write_text("Mar 4 10:00:00 h CEF:0|Vend|Prod|1.0|100|Name here|5|src=1.2.3.4 dst=5.6.7.8 msg=a b c\n",
                 encoding="utf-8")
    f = recs(p, "cef")[0].fields
    assert f["cef_vendor"] == "Vend" and f["cef_name"] == "Name here" and f["cef_severity"] == "5"
    assert f["src"] == "1.2.3.4" and f["dst"] == "5.6.7.8" and f["msg"] == "a b c"


def test_leef(tmp_path):
    p = tmp_path / "a.leef"
    p.write_text("LEEF:1.0|Vend|Prod|1.0|Evt1|src=1.2.3.4\tdst=5.6.7.8\n", encoding="utf-8")
    f = recs(p, "leef")[0].fields
    assert f["leef_vendor"] == "Vend" and f["leef_event_id"] == "Evt1"
    assert f["src"] == "1.2.3.4" and f["dst"] == "5.6.7.8"


def test_text(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("one\n\ntwo\n", encoding="utf-8")
    r = recs(p, "text")
    assert [x.fields["message"] for x in r] == ["one", "two"]
    assert r[1].line_no == 3


def test_multiline_continuation_joined(tmp_path):
    p = tmp_path / "a.log"
    p.write_text("2021-01-01 ERROR boom\n\tat foo()\n\tat bar()\n2021-01-02 INFO ok\n", encoding="utf-8")
    r = recs(p, "text", continuation_regex=r"^\s")
    assert len(r) == 2
    assert r[0].fields["message"] == "2021-01-01 ERROR boom\n\tat foo()\n\tat bar()"
    assert r[0].line_no == 1 and r[1].line_no == 4


def test_garbage_line_is_skip_not_crash(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_bytes(b'{"a": 1}\n\x00\xff\xfe garbage {{\n{"a": 3}\n[1, 2]\n')
    r = recs(p, "jsonl")
    assert [type(x) for x in r] == [Record, Skip, Record, Skip]
    assert r[1].line_no == 2


def test_gz_stream(tmp_path):
    p = tmp_path / "a.jsonl.gz"
    with gzip.open(p, "wb") as f:
        f.write(b'{"a": 1}\n{"a": 2}\n')
    assert [r.fields["a"] for r in recs(p, "jsonl", gz=True)] == ["1", "2"]


def test_large_jsonl_streams_flat_memory(tmp_path):
    p = tmp_path / "big.jsonl"
    line = '{"ts": "2021-01-01T00:00:00Z", "msg": "' + "x" * 60 + '", "n": %d}\n'
    with open(p, "w", encoding="utf-8") as f:
        for i in range(200_000):
            f.write(line % i)
    tracemalloc.start()
    n = 0
    for r in iter_records(p, "jsonl", max_json_array_bytes=CAP):
        n += 1
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert n == 200_000
    assert peak < 50 * 1024 * 1024


def test_sample_head_and_middle(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("".join(f"line number {i:05d}\n" for i in range(2000)), encoding="utf-8")
    s = read_sample(p, "text")
    assert len(s) == 250
    assert s[0].fields["message"] == "line number 00000"
    assert s[199].fields["message"] == "line number 00199"
    mid = [int(x.fields["message"].split()[-1]) for x in s[200:]]
    assert mid == sorted(mid) and 900 < mid[0] < 1100
    short = tmp_path / "s.txt"
    short.write_text("a\nb\nc\n", encoding="utf-8")
    assert len(read_sample(short, "text")) == 3


def test_sample_gz_and_json_array_use_records_200_249(tmp_path):
    p = tmp_path / "a.jsonl.gz"
    with gzip.open(p, "wb") as f:
        for i in range(1000):
            f.write(json.dumps({"i": i}).encode() + b"\n")
    s = read_sample(p, "jsonl", gz=True)
    assert [r.fields["i"] for r in s] == [str(i) for i in range(250)]
    q = tmp_path / "a.json"
    q.write_text(json.dumps([{"i": i} for i in range(1000)]), encoding="utf-8")
    s = read_sample(q, "json_array", max_json_array_bytes=CAP)
    assert len(s) == 250


def test_utf16_csv_fields(tmp_path):
    p = tmp_path / "u16.csv"
    p.write_bytes("time,user\n1,alice\n2,bob\n".encode("utf-16"))
    r = recs(p, "csv")
    assert r[0].fields == {"time": "1", "user": "alice"}
    assert r[1].fields["user"] == "bob"


def test_raw_truncated(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("x" * 5000 + "\n", encoding="utf-8")
    r = recs(p, "text")
    assert len(r[0].raw) <= 2000


def test_csv_header_regex_preamble_skipped_once(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("Report generated 2021\nby tool\ntime,user\n1,alice\n2,bob\n", encoding="utf-8")
    r = recs(p, "csv", header_regex=r"^time,user")
    skips = [x for x in r if isinstance(x, Skip)]
    assert len(skips) == 1 and "2 preamble" in skips[0].reason
    assert [x.fields["user"] for x in r if isinstance(x, Record)] == ["alice", "bob"]


def test_csv_header_regex_not_found_falls_back_to_first_line(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("time,user\n1,alice\n", encoding="utf-8")
    r = recs(p, "csv", header_regex=r"^nomatch")
    assert [x.reason for x in r if isinstance(x, Skip)] == ["header not found"]
    assert [x.fields for x in r if isinstance(x, Record)] == [{"time": "1", "user": "alice"}]


def test_w3c_with_header_regex_still_parses(tmp_path):
    p = tmp_path / "ex.log"
    p.write_text("#Fields: date time c-ip\n2021-01-01 10:00:00 1.2.3.4\n", encoding="utf-8")
    r = recs(p, "w3c", header_regex=r"#Fields:.*c-ip")
    assert len(r) == 1 and isinstance(r[0], Record) and r[0].fields["c-ip"] == "1.2.3.4"


def test_syslog_unaffected_by_header_regex(tmp_path):
    p = tmp_path / "syslog"
    p.write_text("Mar  4 10:00:01 h1 sshd[1]: hi\n", encoding="utf-8")
    r = recs(p, "syslog", header_regex=r"Mar")
    assert len(r) == 1 and isinstance(r[0], Record)


def test_csv_error_mid_stream_is_per_row_skip(tmp_path):
    p = tmp_path / "a.csv"
    big = "x" * (1 << 21)  # exceeds the csv field limit
    p.write_text(f"a,b\n1,2\n3,{big}\n5,6\n7,8\n", encoding="utf-8")
    r = recs(p, "csv")
    ok = [x.fields["a"] for x in r if isinstance(x, Record)]
    assert "1" in ok and "7" in ok
    assert any(isinstance(x, Skip) for x in r)


def test_huge_line_without_newline_is_skipped_flat_memory(tmp_path):
    p = tmp_path / "huge.log"
    p.write_bytes(b"first\n" + b"y" * (5 * 1024 * 1024) + b"\nlast\n")
    tracemalloc.start()
    r = recs(p, "text")
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert [x.fields["message"] for x in r if isinstance(x, Record)] == ["first", "last"]
    assert [x.reason for x in r if isinstance(x, Skip)] == ["line too long"]
    assert peak < 20 * 1024 * 1024
    q = tmp_path / "huge2.log"
    q.write_bytes(b"z" * (5 * 1024 * 1024))
    r = recs(q, "text")
    assert len(r) == 1 and isinstance(r[0], Skip)


def test_explicit_delimiter_overrides_sniff(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("a,b;c\n1,2;3\n", encoding="utf-8")
    r = recs(p, "csv", delimiter=";")
    assert r[0].fields == {"a,b": "1,2", "c": "3"}


def test_explicit_encoding(tmp_path):
    p = tmp_path / "a.txt"
    p.write_bytes("caf\xe9\n".encode("cp1252"))
    assert recs(p, "text", encoding="cp1252")[0].fields["message"] == "caf\xe9"


def test_csv_middle_sample_carries_header(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("id,name\n" + "".join(f"{i:05d},n{i}\n" for i in range(3000)), encoding="utf-8")
    s = read_sample(p, "csv")
    assert len(s) == 250
    assert all(set(x.fields) == {"id", "name"} for x in s)
    assert 1000 < int(s[200].fields["id"]) < 2000


def test_w3c_middle_sample_carries_fields(tmp_path):
    p = tmp_path / "ex.log"
    p.write_text("#Fields: date time c-ip\n"
                 + "".join(f"2021-01-01 10:00:00 10.0.{i // 256}.{i % 256}\n" for i in range(3000)),
                 encoding="utf-8")
    s = read_sample(p, "w3c")
    assert len(s) == 250
    assert all(set(x.fields) == {"date", "time", "c-ip"} for x in s)


def test_json_array_cap_boundary(tmp_path):
    body = b'[{"k": "' + b"v" * 100 + b'"}]'
    p = tmp_path / "exact.json"
    p.write_bytes(body)
    assert len(recs(p, "json_array", max_json_array_bytes=len(body))) == 1
    with pytest.raises(LogTooLarge):
        recs(p, "json_array", max_json_array_bytes=len(body) - 1)
    q = tmp_path / "multi_chunk.json"
    pad = b"[" + b",".join([b'{"k": "' + b"v" * 1000 + b'"}'] * 2500) + b"]"  # > 1 MiB
    q.write_bytes(pad)
    assert len(recs(q, "json_array", max_json_array_bytes=len(pad))) == 2500
    with pytest.raises(LogTooLarge):
        recs(q, "json_array", max_json_array_bytes=len(pad) - 1)


def test_csv_short_row_padded_long_row_skipped(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("a,b,c,d\n1,2,3,4\n5,6,7\n8,9,10,11,12\nonly\n", encoding="utf-8")
    r = recs(p, "csv")
    assert [type(x) for x in r] == [Record, Record, Skip, Skip]
    assert r[1].fields == {"a": "5", "b": "6", "c": "7", "d": ""}  # short row: kept, padded
    assert "column count 5 != 4" in r[2].reason and "column count 1 != 4" in r[3].reason


def test_importing_reader_never_lowers_csv_field_limit():
    import subprocess
    import sys

    code = ("import csv; csv.field_size_limit(256*1024*1024); import dfir.logs.reader; "
            "print(csv.field_size_limit())")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == str(256 * 1024 * 1024)


def test_csv_padded_rows_are_flagged(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("a,b,c,d\n1,2,3,4\n5,6,7\n", encoding="utf-8")
    r = recs(p, "csv")
    assert [x.padded for x in r] == [False, True]
