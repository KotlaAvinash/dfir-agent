import json

from dfir.case import Case
from dfir.export.readme import write_case_readme
from dfir.intake.manifest import EvidenceItem, Manifest


def _case(tmp_path):
    c = Case.at(tmp_path / "c")
    c.write_meta({"layout": 2, "case": "Acme", "created_utc": "2026-12-04T00:00:00Z",
                  "tool_version": "1", "investigator": "Jo", "evidence_inputs": []})
    return c


def _manifest(tmp_path):
    it = EvidenceItem.from_dict({"evidence_id": "E001", "path": str(tmp_path / "d.dd"), "kind": "raw_disk",
                                 "size": 1, "mtime_ns": 1, "status": "ready", "label": "ws01-disk",
                                 "host": "WS01", "sha256": "ab" * 32})
    return Manifest([it])


def test_readme_sections_present(tmp_path):
    c = _case(tmp_path)
    out = write_case_readme(c, _manifest(tmp_path), {})
    assert out is not None and out.file == "CASE_README.md"
    text = c.readme_path.read_text(encoding="utf-8")
    for s in ("# Case Acme", "Investigator: Jo", "## Phase status", "## Evidence", "ws01-disk",
              "WS01", "abababababab", "## Where things are", "03_parsed/", "## Open questions", "None"):
        assert s in text, s
    assert not list(c.dir.glob("*.tmp"))


def test_readme_phase_status_reflects_run(tmp_path):
    c = _case(tmp_path)
    write_case_readme(c, _manifest(tmp_path), {"identification": "done", "preservation": "running",
                                               "examination": "failed"})
    text = c.readme_path.read_text(encoding="utf-8")
    assert "| identification | done |" in text and "| preservation | running |" in text
    assert "| examination | failed |" in text and "| reporting | not started |" in text


def test_readme_lists_open_questions(tmp_path):
    c = _case(tmp_path)
    qs = [{"id": "Q1", "kind": "host", "label": "L001_x", "text": "Which host?", "status": "open"},
          {"id": "Q2", "kind": "year", "label": "L002_y", "text": "Done already", "status": "answered"}]
    (c.state_dir / "questions.json").write_text(json.dumps({"questions": qs}), encoding="utf-8")
    write_case_readme(c, Manifest([]), {})
    text = c.readme_path.read_text(encoding="utf-8")
    assert "Q1 (host, L001_x): Which host?" in text and "No evidence registered" in text
    assert "Q2" not in text  # answered questions are not listed


def test_readme_never_raises(tmp_path):
    c = _case(tmp_path)
    c.readme_path.mkdir()  # a directory in the way
    assert write_case_readme(c, Manifest([]), {}) is None
