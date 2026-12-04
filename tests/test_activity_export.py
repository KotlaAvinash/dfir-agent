"""Activity log exports (CSV / Markdown / phase-log zip) and the completeness inventory."""
import csv
import zipfile

from dfir.activity import ActivityLog, describe_file
from dfir.activity_export import (
    export_csv,
    export_md,
    inventory_undeclared,
    logged_paths,
    read_activity,
    zip_phase_logs,
)

CSV_COLS = ["seq", "run_id", "action_id", "ts_start", "ts_end", "duration_s", "phase", "kind", "actor",
            "action", "evidence_id", "tool", "tool_version", "status", "command", "output_path",
            "output_folder", "output_file", "format", "size_bytes", "sha256", "rows", "error", "message"]


def _populate(case_dir):
    log = ActivityLog(case_dir, "r1")
    a = log.start("examination", "step_started", "tool:hayabusa", "scan", evidence_id="E001",
                  tool="hayabusa", tool_version="3.0", command=["C:/Program Files/h.exe", "-d", "x"])
    f1 = case_dir / "work" / "a.jsonl"
    f2 = case_dir / "work" / "b.csv"
    f1.parent.mkdir(parents=True)
    f1.write_bytes(b"{}\n")
    f2.write_bytes(b"a\n")
    a.finish("done", outputs=[describe_file(f1, "jsonl", rows=1), describe_file(f2, "csv")])
    log.event("analysis", "agent_step", "agent:lead", "think", message="=cmd|x")
    log.event("system", "run_started", "system:dfir", "run")
    log.event("identification", "step_finished", "system:intake", "ident|fy\nx", evidence_id="E001",
              message="a | b\nc")
    return log, f1, f2


def test_export_csv_one_row_per_output_and_formula_guard(tmp_path):
    _, f1, f2 = _populate(tmp_path)
    with open(tmp_path / "activity.jsonl", "a", encoding="utf-8") as fh:
        fh.write('{"seq": 99, "trunc')  # crash fragment: skipped
    out = tmp_path / "report" / "activity_log.csv"
    out.parent.mkdir()
    n = export_csv(tmp_path, out)
    rows = list(csv.reader(out.open(encoding="utf-8", newline="")))
    assert rows[0] == CSV_COLS
    body = [dict(zip(CSV_COLS, r)) for r in rows[1:]]
    assert n == len(body) == 6  # start + finish(2 outputs) + 3 events
    fin = [r for r in body if r["kind"] == "step_finished" and r["action"] == "scan"]
    assert [r["output_file"] for r in fin] == ["a.jsonl", "b.csv"]
    assert fin[0]["format"] == "jsonl" and fin[0]["rows"] == "1" and len(fin[0]["sha256"]) == 64
    assert fin[0]["output_path"] == str(f1.resolve()) and fin[0]["output_folder"] == str(f1.parent.resolve())
    assert fin[0]["command"] == '"C:/Program Files/h.exe" -d x'
    assert fin[0]["seq"] == fin[1]["seq"] and fin[0]["run_id"] == "r1"
    start = [r for r in body if r["kind"] == "step_started"][0]
    assert start["output_path"] == "" and start["format"] == "" and start["status"] == "started"
    think = [r for r in body if r["action"] == "think"][0]
    assert think["message"] == "'=cmd|x"
    assert not tmp_path.joinpath("report", "activity_log.csv.tmp").exists()


def test_export_md_sections_in_phase_order(tmp_path):
    _populate(tmp_path)
    out = tmp_path / "activity_log.md"
    export_md(tmp_path, out)
    text = out.read_text(encoding="utf-8")
    heads = [ln for ln in text.splitlines() if ln.startswith("## ")]
    assert heads == ["## 1. Identification", "## 2. Preservation", "## 3. Examination", "## 4. Analysis",
                     "## 5. Reporting", "## System"]
    assert text.count("| Time (UTC) | Actor | Action | Evidence | Status | Duration | Outputs |") >= 4
    exam = text.split("## 3. Examination", 1)[1].split("## 4.", 1)[0]
    assert "a.jsonl · jsonl<br>" in exam and "b.csv · csv" in exam and "tool:hayabusa" in exam
    ident = text.split("## 1. Identification", 1)[1].split("## 2.", 1)[0]
    assert "ident\\|fy x" in ident  # _cell escaping: pipe escaped, newline flattened
    sysw = text.split("## System", 1)[1]
    assert "system:dfir" in sysw and "system:dfir" not in exam


def test_zip_contains_all_phase_logs(tmp_path):
    log, _, _ = _populate(tmp_path)
    log.tool_log_path("E001", "evtx").write_bytes(b"tool output\n")
    out = tmp_path / "report" / "phase_logs.zip"
    out.parent.mkdir()
    zip_phase_logs(tmp_path, out)
    expected = {p.relative_to(tmp_path).as_posix() for p in (tmp_path / "logs").rglob("*") if p.is_file()}
    with zipfile.ZipFile(out) as z:
        names = set(z.namelist())
        assert names == expected
        assert z.read("logs/3-examination/tools/E001-evtx-r1.log") == b"tool output\n"
    assert "logs/3-examination/phase.log" in names and "logs/4-analysis/phase.jsonl" in names


def test_inventory_finds_unlogged_file(tmp_path):
    _, f1, f2 = _populate(tmp_path)
    stray = tmp_path / "work" / "stray.txt"
    stray.write_text("x", encoding="utf-8")
    (tmp_path / "case.duckdb.wal").write_bytes(b"w")
    recs = read_activity(tmp_path)
    paths = logged_paths(recs)
    assert str(f1.resolve()) in paths and str(f2.resolve()) in paths
    found = inventory_undeclared(tmp_path, paths)
    assert [o.file for o in found] == ["stray.txt"]
    assert found[0].format == "txt" and found[0].undeclared is True and found[0].sha256
    assert found[0].to_dict()["undeclared"] is True
    assert "undeclared" not in describe_file(f1, "jsonl").to_dict()
