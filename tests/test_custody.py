from __future__ import annotations

import hashlib
import json
import os

from dfir import custody as custody_mod
from dfir.custody import Custody, verify_custody


def _lines(path):
    return path.read_bytes().split(b"\n")[:-1]


def test_chain_written(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    c.record("a", tool="t")
    c.record("b", evidence_id="E1")
    c.record("c")
    raw = _lines(p)
    recs = [json.loads(x) for x in raw]
    assert recs[0]["prev_sha256"] == "0" * 64
    assert recs[1]["prev_sha256"] == hashlib.sha256(raw[0]).hexdigest()
    assert recs[2]["prev_sha256"] == hashlib.sha256(raw[1]).hexdigest()
    assert recs[1]["evidence_id"] == "E1"
    res = verify_custody(p)
    assert res.ok and res.lines == 3 and res.first_bad_line is None


def test_chain_continues_across_instances(tmp_path):
    p = tmp_path / "custody.jsonl"
    Custody(p).record("a")
    Custody(p).record("b")
    assert verify_custody(p).ok


def test_modified_line_detected(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    for n in "abcd":
        c.record(n, tool="x")
    raw = _lines(p)
    raw[1] = raw[1].replace(b'"tool": "x"', b'"tool": "y"')
    p.write_bytes(b"\n".join(raw) + b"\n")
    res = verify_custody(p)
    assert not res.ok
    assert res.first_bad_line == 3  # line after the modified one fails the link


def test_deleted_line_detected(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    for n in "abcd":
        c.record(n)
    raw = _lines(p)
    del raw[1]
    p.write_bytes(b"\n".join(raw) + b"\n")
    res = verify_custody(p)
    assert not res.ok and res.first_bad_line == 2


def test_deleted_first_line_detected(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    for n in "abc":
        c.record(n)
    raw = _lines(p)[1:]
    p.write_bytes(b"\n".join(raw) + b"\n")
    res = verify_custody(p)
    assert not res.ok and res.first_bad_line == 1


def test_legacy_prefix_accepted(tmp_path):
    p = tmp_path / "custody.jsonl"
    legacy = [json.dumps({"action": "old1"}), json.dumps({"action": "old2"})]
    p.write_text("\n".join(legacy) + "\n", encoding="utf-8")
    c = Custody(p)
    c.record("new1")
    c.record("new2")
    res = verify_custody(p)
    assert res.ok and res.lines == 4
    # first chained line links to the last legacy line
    first_new = json.loads(_lines(p)[2])
    assert first_new["prev_sha256"] == hashlib.sha256(legacy[1].encode()).hexdigest()


def test_legacy_after_chained_rejected(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    c.record("a")
    with p.open("ab") as f:
        f.write(json.dumps({"action": "injected"}).encode() + b"\n")
    res = verify_custody(p)
    assert not res.ok and res.first_bad_line == 2


def test_invalid_json_and_missing_file(tmp_path):
    p = tmp_path / "custody.jsonl"
    assert verify_custody(p).ok and verify_custody(p).lines == 0
    Custody(p).record("a")
    with p.open("ab") as f:
        f.write(b"not json\n")
    res = verify_custody(p)
    assert not res.ok and res.first_bad_line == 2


def test_fsync_called(tmp_path, monkeypatch):
    calls = []
    real = os.fsync
    monkeypatch.setattr(custody_mod.os, "fsync", lambda fd: (calls.append(fd), real(fd))[1])
    Custody(tmp_path / "custody.jsonl").record("a")
    assert calls


def test_large_log_prev_line_read_is_tail_only(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    big = "x" * 200_000
    c.record("a", blob=big)
    c.record("b", blob=big)
    assert verify_custody(p).ok


def test_partial_line_after_crash_stands_alone_and_chain_continues(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    c.record("a")
    with p.open("ab") as f:
        f.write(b'{"action": "crash')  # no trailing newline
    c.record("b")
    c.record("c")
    raw = _lines(p)
    assert len(raw) == 4
    assert json.loads(raw[2])["prev_sha256"] == hashlib.sha256(raw[1]).hexdigest()
    res = verify_custody(p)
    assert not res.ok and res.first_bad_line == 2 and "JSON" in res.reason
    assert res.lines == 4


def test_later_break_still_reported_after_partial(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    c.record("a")
    c.record("b")
    c.record("c")
    raw = _lines(p)
    raw[1] = b"garbage"
    p.write_bytes(b"\n".join(raw) + b"\n")
    res = verify_custody(p)
    assert res.first_bad_line == 2 and not res.ok
    assert [ln for ln, _ in res.problems] == [2, 3] and res.problems_total == 2
    assert res.problems[0][1] == res.reason


def test_problems_capped_but_counted(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    for i in range(40):
        c.record(f"r{i}")
    raw = _lines(p)
    raw = [b"garbage" if i % 2 == 0 else r for i, r in enumerate(raw)]
    p.write_bytes(b"\n".join(raw) + b"\n")
    res = verify_custody(p)
    assert len(res.problems) == 20 and res.problems_total > 20
    assert res.problems[0][0] == res.first_bad_line == 1
    assert verify_custody(tmp_path / "none.jsonl").problems == []


def test_chained_flag(tmp_path):
    p = tmp_path / "custody.jsonl"
    p.write_text(json.dumps({"action": "old"}) + "\n", encoding="utf-8")
    legacy = verify_custody(p)
    assert legacy.ok and not legacy.chained
    Custody(p).record("new")
    assert verify_custody(p).chained
    assert not verify_custody(tmp_path / "missing.jsonl").chained


def test_blank_lines_are_ignored_by_writer_and_verifier(tmp_path):
    p = tmp_path / "custody.jsonl"
    c = Custody(p)
    c.record("a")
    with p.open("ab") as f:
        f.write(b"\n\r\n\n")  # stray blank lines (editor, crash, manual touch)
    c.record("b")
    r = verify_custody(p)
    assert r.ok and r.first_bad_line is None and r.chained
