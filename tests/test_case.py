import json

from dfir.case import Case
from dfir.custody import Custody


def test_case_open_creates_layout_with_spaces(tmp_path):
    c = Case.open(tmp_path/"my cases", "case 1")
    for d in (c.work_dir, c.state_dir, c.agents_dir, c.report_dir):
        assert d.is_dir()
    assert Case.open(tmp_path/"my cases", "case 1").dir == c.dir


def test_state_roundtrip(tmp_path):
    c = Case.open(tmp_path, "c")
    c.save_state("steps", {"E001": {"hash": "done"}})
    assert c.load_state("steps") == {"E001": {"hash": "done"}}
    assert c.load_state("missing") == {}


def test_custody_is_append_only_jsonl(tmp_path):
    cu = Custody(tmp_path/"custody.log")
    cu.record("intake", input_sha256="ab")
    cu.record("parse", tool="hayabusa", args=["csv-timeline"])
    lines = [json.loads(l) for l in (tmp_path/"custody.log").read_text().splitlines()]
    assert [l["action"] for l in lines] == ["intake", "parse"]
    assert lines[0]["ts_utc"].endswith("Z")


import pytest


@pytest.mark.parametrize("bad", ["", ".", "..", "../x", "a/b", "a\\b", "C:\\x", "C:x", "/abs", "x\x00y", " .. "])
def test_case_open_rejects_unsafe_ids(tmp_path, bad):
    root = tmp_path / "cases"
    with pytest.raises(ValueError, match="case"):
        Case.open(root, bad)
    assert not root.exists()


def test_case_open_accepts_spaces(tmp_path):
    assert Case.open(tmp_path, "t 1").dir == tmp_path / "t 1"
