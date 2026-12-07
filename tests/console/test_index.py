from __future__ import annotations

import json

from dfir.activity import ActivityLog
from dfir.console.index import ActivityIndex, IndexCache

from .conftest import make_case


def _index(case_dir) -> ActivityIndex:
    idx = ActivityIndex(case_dir / "logs" / "activity.jsonl")
    idx.refresh()
    return idx


def test_page_filters_and_total(case_root):
    idx = _index(make_case(case_root))
    all_total = len(idx.records())
    assert idx.page(kind="finding_recorded")["total"] == 2
    p = idx.page(limit=5)
    seqs = [r["seq"] for r in p["records"]]
    assert len(seqs) == 5 and seqs == sorted(seqs)
    assert p["next_after_seq"] == seqs[-1]
    seen, after = [], 0
    while after is not None:
        p = idx.page(after_seq=after, limit=7)
        seen += [r["seq"] for r in p["records"]]
        after = p["next_after_seq"]
    assert seen == [r["seq"] for r in idx.records()]
    assert idx.page(after_seq=idx.last_seq()) == {"records": [], "next_after_seq": None, "total": all_total}


def test_runs_newest_first(case_root):
    case_dir = make_case(case_root)
    log = ActivityLog(case_dir, "20261205T000000Z")
    log.event("system", "run_started", "system:cli", "run")
    idx = _index(case_dir)
    assert idx.runs() == ["20261205T000000Z", "20261204T100000Z"]
    assert idx.latest_run() == "20261205T000000Z"


def test_partial_line_waits_for_newline(case_root):
    case_dir = make_case(case_root)
    path = case_dir / "logs" / "activity.jsonl"
    idx = _index(case_dir)
    n = len(idx.records())
    new_seq = idx.last_seq() + 1
    raw = json.dumps({"seq": new_seq, "run_id": "20261204T100000Z", "kind": "x"}).encode()
    with path.open("ab") as fh:
        fh.write(raw)
    idx.refresh()
    assert len(idx.records()) == n and idx.last_seq() == new_seq - 1
    with path.open("ab") as fh:
        fh.write(b"\n")
    idx.refresh()
    idx.refresh()
    assert [r["seq"] for r in idx.records()].count(new_seq) == 1 and len(idx.records()) == n + 1


def test_shrunk_file_reindexes(case_root):
    case_dir = make_case(case_root)
    path = case_dir / "logs" / "activity.jsonl"
    idx = _index(case_dir)
    assert len(idx.records()) > 3
    lines = path.read_bytes().splitlines(keepends=True)[:3]
    path.write_bytes(b"".join(lines))
    idx.refresh()
    assert len(idx.records()) == 3


def test_garbage_lines_skipped(case_root):
    case_dir = make_case(case_root)
    path = case_dir / "logs" / "activity.jsonl"
    n = len(_index(case_dir).records())
    with path.open("ab") as fh:
        fh.write(b'not json\n[]\n{"seq": "x"}\n{"seq": true}\n\xff\xfe\n')
    assert len(_index(case_dir).records()) == n


def test_missing_log(tmp_path):
    idx = ActivityIndex(tmp_path / "nope" / "activity.jsonl")
    idx.refresh()
    assert idx.records() == [] and idx.last_seq() == 0 and idx.runs() == [] and idx.latest_run() is None


def test_run_of_seq(case_root):
    idx = _index(make_case(case_root))
    assert idx.run_of_seq(1) == "20261204T100000Z"
    assert idx.run_of_seq(99999) is None


def test_out_of_order_and_after(tmp_path):
    path = tmp_path / "a.jsonl"
    path.write_text('{"seq": 2, "run_id": "r"}\n{"seq": 1, "run_id": "r"}\n{"seq": 3, "run_id": "r"}\n')
    idx = _index_for(path)
    assert [r["seq"] for r in idx.records()] == [1, 2, 3]
    assert [r["seq"] for r in idx.after(1)] == [2, 3]
    assert [r["seq"] for r in idx.after(0, limit=1)] == [1]


def _index_for(path) -> ActivityIndex:
    idx = ActivityIndex(path)
    idx.refresh()
    return idx


def test_index_cache_returns_same_refreshed_index(case_root):
    case_dir = make_case(case_root)
    cache = IndexCache()
    a = cache.get(case_dir)
    n = len(a.records())
    ActivityLog(case_dir, "20261205T000000Z").event("system", "run_started", "system:cli", "run")
    b = cache.get(case_dir / ".." / case_dir.name)
    assert a is b and len(b.records()) == n + 1
