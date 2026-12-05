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
            "output_folder", "output_file", "format", "size_bytes", "sha256", "md5", "rows", "error", "message"]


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
    with open(tmp_path / "logs" / "activity.jsonl", "a", encoding="utf-8") as fh:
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
    assert "a.jsonl · jsonl · md5 " in exam and "b.csv · csv" in exam and "tool:hayabusa" in exam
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


def test_activity_export_shows_md5(tmp_path):
    import json
    (tmp_path / "logs").mkdir()
    out = {"path": "C:/c/f.txt", "folder": "C:/c", "file": "f.txt", "format": "text", "size_bytes": 1,
           "sha256": "0" * 64, "md5": "1" * 32, "rows": None}
    old = dict(out, path="C:/c/old.txt", file="old.txt")
    del old["md5"]  # an old record without md5 still exports
    rec = {"seq": 1, "action_id": 1, "run_id": "r", "ts_start": "t", "ts_end": "t", "duration_s": 0,
           "phase": "reporting", "kind": "artifact_written", "actor": "a", "action": "x", "outputs": [out, old],
           "status": "done"}
    (tmp_path / "logs" / "activity.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
    export_csv(tmp_path, tmp_path / "a.csv")
    with open(tmp_path / "a.csv", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert [r["md5"] for r in rows] == ["1" * 32, ""]
    export_md(tmp_path, tmp_path / "a.md")
    assert "md5 " + "1" * 32 in (tmp_path / "a.md").read_text(encoding="utf-8")


def test_large_log_streams_with_correct_counts(tmp_path):
    import json
    n = 50_000
    phases = ["identification", "preservation", "examination", "analysis", "reporting", "system"]
    (tmp_path / "logs").mkdir()
    with open(tmp_path / "logs" / "activity.jsonl", "w", encoding="utf-8", newline="\n") as fh:
        for i in range(1, n + 1):
            outs = [{"path": f"C:/c/f{i}-{k}.txt", "folder": "C:/c", "file": f"f{i}-{k}.txt",
                     "format": "text", "size_bytes": 1, "sha256": "0" * 64, "rows": None}
                    for k in range(i % 3)]  # 0, 1 or 2 outputs
            fh.write(json.dumps({"seq": i, "action_id": i, "run_id": "r", "ts_start": "t", "ts_end": "t",
                                 "duration_s": 0, "phase": phases[i % 6], "kind": "artifact_written",
                                 "actor": "a", "action": "x", "evidence_id": None, "tool": "",
                                 "tool_version": "", "command": None, "inputs": None, "outputs": outs,
                                 "status": "done", "message": "", "error": None, "details": None}) + "\n")
        fh.write('{"seq": 50001, "frag')  # crash fragment
    expected_rows = sum(max(1, i % 3) for i in range(1, n + 1))
    assert export_csv(tmp_path, tmp_path / "a.csv") == expected_rows
    with open(tmp_path / "a.csv", encoding="utf-8", newline="") as fh:
        assert sum(1 for _ in csv.reader(fh)) == expected_rows + 1
    export_md(tmp_path, tmp_path / "a.md")
    text = (tmp_path / "a.md").read_text(encoding="utf-8")
    assert sum(ln.startswith("| t |") for ln in text.splitlines()) == n
    sysw = text.split("## System", 1)[1]
    assert sum(ln.startswith("| t |") for ln in sysw.splitlines()) == n // 6
    assert len(logged_paths(read_activity(tmp_path))) == sum(i % 3 for i in range(1, n + 1))


def test_symlinks_skipped_by_zip_and_inventory(tmp_path, monkeypatch):
    import os
    from pathlib import Path
    log, _, _ = _populate(tmp_path)
    target = tmp_path.parent / (tmp_path.name + "-outside.txt")
    target.write_text("secret", encoding="utf-8")
    links = [tmp_path / "logs" / "link.txt", tmp_path / "work" / "link2.txt"]
    try:
        for ln in links:
            os.symlink(target, ln)
    except (OSError, NotImplementedError):  # no symlink privilege (Windows): simulate them
        for ln in links:
            ln.write_text("secret", encoding="utf-8")
        real = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda self: self.name.startswith("link") or real(self))
    zip_phase_logs(tmp_path, tmp_path / "z.zip")
    with zipfile.ZipFile(tmp_path / "z.zip") as z:
        assert "logs/link.txt" not in z.namelist()
    found = inventory_undeclared(tmp_path, logged_paths(read_activity(tmp_path)))
    assert {o.file for o in found} == {"z.zip"}


def test_inventory_never_hashes_archive_secrets(tmp_path):
    sec = tmp_path / "_system" / "state" / "secrets"
    sec.mkdir(parents=True)
    (sec / "Q001").write_text("synthetic-pass", encoding="utf-8")
    (tmp_path / "_system" / "state" / "questions.lock").write_text("x", encoding="utf-8")
    (tmp_path / "other.bin").write_bytes(b"x")
    found = inventory_undeclared(tmp_path, set())
    names = {o.path.replace("\\", "/").rsplit("/", 1)[-1] for o in found}
    assert "other.bin" in names and "Q001" not in names and "questions.lock" not in names


def test_inventory_skips_loader_temp_files(tmp_path):
    """_system/tmp holds DuckDB spill files and the loader's short-lived spools: like the lock
    files they are scratch, never case outputs."""
    tmp = tmp_path / "_system" / "tmp"
    tmp.mkdir(parents=True)
    (tmp / "duckdb_temp_storage-0.tmp").write_bytes(b"x")
    (tmp / "dfir-load-1.fix.jsonl").write_text("{}", encoding="utf-8")
    (tmp_path / "_system" / "tmpfile.txt").write_text("x", encoding="utf-8")
    names = {o.path.replace("\\", "/").rsplit("/", 1)[-1] for o in inventory_undeclared(tmp_path, set())}
    assert names == {"tmpfile.txt"}
