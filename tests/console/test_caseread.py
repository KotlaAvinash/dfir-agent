from __future__ import annotations

import os
from pathlib import Path

import pytest

from dfir.console import caseread, derive
from dfir.console.caseread import BadPath, PHASE_LOG_CHUNK
from dfir.console.index import ActivityIndex
from .conftest import MD5_E001, RUN_ID, SHA_E001, make_case


def _run_of_seq(case_dir: Path):
    idx = ActivityIndex(case_dir / "logs" / "activity.jsonl")
    idx.refresh()
    return idx.run_of_seq


def test_list_and_resolve_cases(case_root):
    case = make_case(case_root)
    (case_root / "plain").mkdir()
    (case_root / "afile.txt").write_text("x", encoding="utf-8")
    only_log = case_root / "only-log"
    (only_log / "logs").mkdir(parents=True)
    (only_log / "logs" / "activity.jsonl").write_text("", encoding="utf-8")
    assert [p.name for p in caseread.list_case_dirs(case_root)] == ["case-a", "only-log"]
    assert caseread.list_case_dirs(case_root / "missing") == []
    assert caseread.resolve_case(case_root, "case-a") == case
    for bad in ("../x", "a/b", "nope", "case-a\x00", "plain"):
        assert caseread.resolve_case(case_root, bad) is None


def test_read_manifest_custody_questions(case_root):
    case = make_case(case_root)
    items = caseread.read_manifest_items(case)
    assert [i["status"] for i in items] == ["pending", "listed", "missing"]
    assert caseread.read_manifest_items(case_root / "nowhere") == []
    (case / "_system" / "manifest.json").write_text("{not json", encoding="utf-8")
    assert caseread.read_manifest_items(case) == []

    assert caseread.read_brief(case) == "Synthetic brief."
    assert caseread.read_brief(case, limit=5) == "Synth"
    assert caseread.read_brief(case_root / "nowhere") == ""

    recs = caseread.read_custody(case, _run_of_seq(case))
    by = {r["event"]: r for r in recs}
    h = by["hash"]
    assert h["run_id"] == RUN_ID and isinstance(h["activity_seq"], int)
    assert h["sha256"] == SHA_E001 and h["md5"] == MD5_E001 and h["evidence_id"] == "E001"
    assert "dfir-hash" in h["detail"] and "args: E001.E01" in h["detail"]
    assert h["ts"]
    opened = by["case_opened"]
    assert opened["activity_seq"] is None and opened["run_id"] is None
    assert [r["event"] for r in recs] == ["hash", "case_opened"]

    # bad lines are skipped
    cust = case / "01_evidence" / "custody.log"
    cust.write_text(cust.read_text(encoding="utf-8") + "garbage\n[1]\n", encoding="utf-8")
    assert len(caseread.read_custody(case, _run_of_seq(case))) == 2

    qs = caseread.read_questions(case)
    assert len(qs) == 2
    assert caseread.open_question_count(qs) == 1
    assert caseread.open_question_count(
        [{"status": "open", "kind": "summary"}, {"status": "open", "kind": "host"}]) == 1


def test_custody_detail_parts():
    rec = {"ts_utc": "t", "action": "x", "tool": "a", "tool_version": "1", "args": ["p", "q"], "status": "ok",
           "step": "s", "match": "m", "outputs": ["o1", "o2"], "error": "boom"}
    d = caseread._custody_record(rec, lambda s: None)["detail"]
    assert d == "a 1 · args: p q · status ok · step s · match m · outputs: o1, o2 · error: boom"


def test_safe_case_file_ok(case_root):
    case = make_case(case_root)
    want = (case / "00_brief" / "brief.md").resolve()
    assert caseread.safe_case_file(case, "00_brief/brief.md") == want
    assert caseread.safe_case_file(case, "00_brief\\brief.md") == want
    with pytest.raises(BadPath):
        caseread.safe_case_file(case, "07_reports/../00_brief/brief.md")


@pytest.mark.parametrize("rel", ["", "/etc/x", "\\x", "C:x", "C:\\x", "\\\\srv\\share\\x", "a/../../x",
                                 "a\x00b", "_system/state/secrets/Q9", "_SYSTEM/State/Secrets/Q9",
                                 "_system\\state\\secrets\\Q9", "_system/state/secrets"])
def test_safe_case_file_rejects(case_root, rel):
    case = make_case(case_root)
    with pytest.raises(BadPath):
        caseread.safe_case_file(case, rel)


def test_safe_case_file_not_a_file(case_root):
    case = make_case(case_root)
    with pytest.raises(FileNotFoundError):
        caseread.safe_case_file(case, "00_brief")
    with pytest.raises(FileNotFoundError):
        caseread.safe_case_file(case, "00_brief/missing.md")


def test_safe_case_file_symlink_escape(case_root, tmp_path):
    case = make_case(case_root)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    try:
        os.symlink(outside, case / "link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("no symlink privilege")
    with pytest.raises(BadPath):
        caseread.safe_case_file(case, "link.txt")


def test_phase_log_tail_and_follow(case_root):
    case = make_case(case_root)
    exam = caseread.phase_log(case, "examination", None)
    kinds = {f["name"]: f["kind"] for f in exam["files"]}
    assert kinds["phase.log"] == "phase_log" and kinds["phase.jsonl"] == "phase_jsonl"
    tool = [f for f in exam["files"] if f["kind"] == "tool_log"]
    assert tool and tool[0]["path"].startswith("logs/3-examination/tools/") and tool[0]["size_bytes"] > 0
    assert [f["name"] for f in exam["files"]] == sorted(f["name"] for f in exam["files"])
    ana = caseread.phase_log(case, "analysis", None)
    assert any(f["kind"] == "agent_log" for f in ana["files"])

    log = exam["log"]
    assert log["path"] == "logs/3-examination/phase.log"
    assert log["text"].endswith("\n") and log["next_offset"] == log["size"] and log["truncated"] is False
    path = case / "logs" / "3-examination" / "phase.log"
    with path.open("ab") as fh:
        fh.write("new line\n".encode())
    more = caseread.phase_log(case, "examination", log["next_offset"])["log"]
    assert more["text"] == "new line\n"
    assert more["offset"] == log["next_offset"] and more["next_offset"] == more["size"]
    assert caseread.phase_log(case, "nonsense", None) is None
    # offset past the end resets to 0
    reset = caseread.phase_log(case, "examination", 10**9)["log"]
    assert reset["offset"] == 0

    # a partial last line is not consumed
    with path.open("ab") as fh:
        fh.write(b"half")
    part = caseread.phase_log(case, "examination", more["next_offset"])["log"]
    assert part["text"] == "" and part["next_offset"] == more["next_offset"]

    # missing phase.log
    (case / "logs" / "5-reporting" / "phase.log").unlink()
    (case / "logs" / "5-reporting" / "phase.jsonl").unlink()
    gone = caseread.phase_log(case, "reporting", None)
    assert gone["files"] == [] and gone["log"]["size"] == 0 and gone["log"]["text"] == ""


def test_phase_log_big_file_truncates_at_line_boundary(case_root):
    case = make_case(case_root)
    path = case / "logs" / "3-examination" / "phase.log"
    lines = "".join(f"line {i:06d} {'x' * 40}\n" for i in range(6000))  # ~300 KB
    path.write_text(lines, encoding="utf-8")
    assert path.stat().st_size > PHASE_LOG_CHUNK + 30000
    log = caseread.phase_log(case, "examination", None)["log"]
    assert log["truncated"] is True
    assert log["text"].startswith("line ") and log["text"].endswith("\n")
    assert log["next_offset"] == log["size"]
    # reading from 0 yields a full chunk cut at a newline, flagged truncated
    first = caseread.phase_log(case, "examination", 0)["log"]
    assert first["truncated"] is True and first["text"].endswith("\n")
    assert first["next_offset"] <= PHASE_LOG_CHUNK and first["text"].startswith("line 000000")


def test_case_rel_does_not_resolve_paths_already_under_the_case(case_root, monkeypatch):
    """M2: outputs under the case dir match by string prefix; only the case dir itself is resolved."""
    import pathlib
    case = make_case(case_root)
    caseread._BASE_CACHE.clear()
    calls = []
    orig = pathlib.Path.resolve

    def counting(self, *a, **k):
        calls.append(str(self))
        return orig(self, *a, **k)

    monkeypatch.setattr(pathlib.Path, "resolve", counting)
    for i in range(20):
        assert caseread.case_rel(case, str(case / "logs" / f"x{i}.log")) == f"logs/x{i}.log"
    assert len(calls) <= 1
    # anything the prefix check cannot settle still goes through resolve()
    assert caseread.case_rel(case, str(case / "logs" / ".." / ".." / "x")) is None
    assert caseread.case_rel(case, case / "logs" / ".." / "00_brief" / "brief.md") == "00_brief/brief.md"
    assert caseread.case_rel(case, str(case_root / "case-ab" / "x.log")) is None
    assert caseread.case_rel(case, str(case)) is None


def _link_dir(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        pass
    if os.name != "nt":
        pytest.skip("cannot create a directory link")
    import _winapi
    _winapi.CreateJunction(str(target), str(link))


def test_phase_log_outside_the_case_is_missing(case_root, tmp_path):
    """M6: a phase.log that resolves outside the case folder is never read."""
    import shutil
    case = make_case(case_root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "phase.log").write_text("secret outside line\n", encoding="utf-8")
    pdir = case / "logs" / "5-reporting"
    shutil.rmtree(pdir)
    _link_dir(pdir, outside)
    try:
        got = caseread.phase_log(case, "reporting", None)
        log = got["log"]
        assert log["text"] == "" and log["size"] == 0 and log["next_offset"] == 0
        assert got["files"] == []
        assert caseread.phase_log(case, "reporting", 0)["log"]["text"] == ""
    finally:
        os.rmdir(pdir) if os.name == "nt" else os.unlink(pdir)


def _junction(link: Path, target: Path) -> None:
    """A directory junction (Windows, no privilege needed); skip elsewhere or when it cannot be made."""
    import subprocess
    if os.name != "nt":
        pytest.skip("directory junctions are Windows-only")
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    if r.returncode != 0 or not link.is_dir():
        pytest.skip("cannot create a directory junction")


def test_phase_log_lists_nothing_from_dirs_outside_the_case(case_root, tmp_path):
    """Follow-up: a tools/ or phase dir junctioned out of the case lists no files from there."""
    import shutil
    case = make_case(case_root)
    out_tools = tmp_path / "out-tools"
    out_tools.mkdir()
    (out_tools / "E009-outside.log").write_text("outside tool log\n", encoding="utf-8")
    tools = case / "logs" / "3-examination" / "tools"
    shutil.rmtree(tools)
    _junction(tools, out_tools)
    out_phase = tmp_path / "out-phase"
    out_phase.mkdir()
    for name in ("phase.log", "phase.jsonl", "x.log"):
        (out_phase / name).write_text("outside\n", encoding="utf-8")
    (out_phase / "agents").mkdir()
    (out_phase / "agents" / "lead-x.log").write_text("outside\n", encoding="utf-8")
    pdir = case / "logs" / "4-analysis"
    shutil.rmtree(pdir)
    _junction(pdir, out_phase)
    try:
        exam = caseread.phase_log(case, "examination", None)
        assert not [f for f in exam["files"] if f["kind"] == "tool_log"]
        assert {f["name"] for f in exam["files"]} == {"phase.log", "phase.jsonl"}
        assert exam["log"]["text"]  # the phase dir itself is inside the case
        ana = caseread.phase_log(case, "analysis", None)
        assert ana["files"] == [] and ana["log"]["text"] == "" and ana["log"]["size"] == 0
    finally:
        os.rmdir(tools)
        os.rmdir(pdir)


def test_steps_do_not_tail_a_tool_log_outside_the_case(case_root, tmp_path):
    """Follow-up: the chosen tool log is resolved; outside the case it has no path and no tail."""
    import shutil
    case = make_case(case_root)
    tools = case / "logs" / "3-examination" / "tools"
    name = f"E001-hayabusa-{RUN_ID}.log"
    outside = tmp_path / "out-tools"
    outside.mkdir()
    (outside / name).write_text("outside secret line\n", encoding="utf-8")
    shutil.rmtree(tools)
    _junction(tools, outside)
    try:
        idx = ActivityIndex(case / "logs" / "activity.jsonl")
        idx.refresh()
        run = derive.run_records(idx.records(), RUN_ID)
        hay = {s["action"]: s for s in derive.steps(run, case, live=False)}["hayabusa"]
        assert hay["log_path"] is None and hay["log_tail"] is None
    finally:
        os.rmdir(tools)


def test_case_rel_resolves_relative_case_dir(case_root, monkeypatch):
    case = make_case(case_root)
    target = case / "logs" / "x.log"
    assert caseread.case_rel(case, str(target)) == "logs/x.log"
    assert caseread.case_rel(case, str(case.parent / "case-ab" / "x.log")) is None
    assert caseread.case_rel(case, str(case)) is None
    assert caseread.case_rel(case, "") is None
    monkeypatch.chdir(case_root)
    assert caseread.case_rel(Path("case-a"), str(target)) == "logs/x.log"

    idx = ActivityIndex(case / "logs" / "activity.jsonl")
    idx.refresh()
    run = derive.run_records(idx.records(), RUN_ID)
    got = {s["action"]: s for s in derive.steps(run, Path("case-a"), live=False)}
    assert got["hayabusa"]["log_path"] == "logs/3-examination/tools/E001-hayabusa-20261204T100000Z.log"
    assert got["hayabusa"]["log_tail"]
