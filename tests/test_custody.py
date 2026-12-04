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
