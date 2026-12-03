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
