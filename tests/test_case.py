import json
from pathlib import Path

import pytest

from dfir.case import Case, LayoutError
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


def test_case_dir_is_absolute_for_relative_root(tmp_path, monkeypatch):
    # Regression (C1): a relative --cases-dir leaked relative paths into tool argv.
    monkeypatch.chdir(tmp_path)
    c = Case.open(Path("cases"), "rel")
    assert c.dir.is_absolute() and c.dir == (tmp_path / "cases" / "rel").resolve()
    assert c.work_dir.is_absolute()
    assert Case.validate_id(Path("cases"), "rel").is_absolute()


LAYOUT2_DIRS = ["brief_dir", "evidence_dir", "extracted_dir", "parsed_dir", "detections_dir", "timeline_dir",
                "analysis_dir", "agents_dir", "reports_dir", "interim_dir", "report_dir", "logs_dir",
                "system_dir", "state_dir", "work_dir"]


def test_layout2_dirs_created(tmp_path):
    c = Case.at(tmp_path / "c")
    for name in LAYOUT2_DIRS:
        assert getattr(c, name).is_dir(), name
        assert getattr(c, name).is_absolute()


def test_paths_are_layout2(tmp_path):
    c = Case.at(tmp_path)
    rel = lambda p: p.relative_to(tmp_path).parts
    assert rel(c.db_path) == ("_system", "case.duckdb")
    assert rel(c.manifest_path) == ("_system", "manifest.json")
    assert rel(c.custody_path) == ("01_evidence", "custody.log")
    assert rel(c.register_path) == ("01_evidence", "evidence_register.csv")
    assert rel(c.brief_path) == ("00_brief", "brief.md")
    assert rel(c.report_dir) == ("07_reports", "final")
    assert rel(c.interim_dir) == ("07_reports", "interim")
    assert rel(c.agents_dir) == ("06_analysis", "agents")
    assert rel(c.activity_path) == ("logs", "activity.jsonl")
    assert rel(c.readme_path) == ("CASE_README.md",) and rel(c.meta_path) == ("case.json",)


def test_layout1_folder_refused(tmp_path):
    (tmp_path / "manifest.json").write_text("{}")
    with pytest.raises(LayoutError):
        Case.at(tmp_path)


def test_case_json_other_layout_refused(tmp_path):
    (tmp_path / "case.json").write_text('{"layout": 1}')
    with pytest.raises(LayoutError):
        Case.at(tmp_path)


def test_meta_roundtrip(tmp_path):
    c = Case.at(tmp_path)
    assert c.meta() == {}
    c.write_meta({"layout": 2, "case_id": "x"})
    assert c.meta() == {"layout": 2, "case_id": "x"}
    assert Case.at(tmp_path).meta()["case_id"] == "x"  # layout 2 reopens fine


def test_atomic_write_retries_a_briefly_open_target(tmp_path, monkeypatch):
    """On Windows os.replace fails while another process has the target open for a moment (a
    reader of the step state): retried, not raised."""
    import dfir.case as case_mod
    real = case_mod.os.replace
    fails = {"n": 2}

    def flaky(a, b):
        if fails["n"]:
            fails["n"] -= 1
            raise PermissionError(5, "Access is denied")
        return real(a, b)
    monkeypatch.setattr(case_mod.os, "replace", flaky)
    case_mod.atomic_write_text(tmp_path / "s.json", "{}")
    assert (tmp_path / "s.json").read_text(encoding="utf-8") == "{}" and fails["n"] == 0
    fails["n"] = 10**6  # a target that stays locked still raises
    with pytest.raises(PermissionError):
        case_mod.atomic_write_text(tmp_path / "s.json", "{}")
