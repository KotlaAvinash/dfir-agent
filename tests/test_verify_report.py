import csv
import json
from pathlib import Path

import pytest

from dfir.agents.loop import AgentResult
from dfir.case import Case
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.pipeline.runner import StepRecord
from dfir.report.markdown import write_report
from dfir.store.loader import load_rows
from dfir.store.schema import open_agent_store, open_store
from dfir.verify.deterministic import verify_findings


def _rows(path: Path):
    lines = []
    for i, ts in enumerate(["2024-01-01T00:00:03Z", "2024-01-01T00:00:01Z", "2024-01-01T00:00:02Z"], 1):
        lines.append(json.dumps({"kind": "event", "ts_utc": ts, "host": "H1", "artifact": "evtx",
                                 "event_type": "logon", "user": "bob", "message": f"msg|{i}\nline2 <b>x</b>",
                                 "raw_ref": f"r{i}"}))
    lines.append(json.dumps({"kind": "detection", "rule_id": "R1", "rule_name": "Rule One",
                             "severity": "high", "mitre": ["T1059"],
                             "event": {"ts_utc": "2024-01-01T00:00:01Z", "message": "d"}}))
    path.write_text("\n".join(lines), encoding="utf-8")


def _finding(con, title, ids, severity="high", status="draft", narrative="n"):
    con.execute("INSERT INTO findings(agent,title,severity,confidence,mitre,narrative,event_ids,status) "
                "VALUES ('lead',?,?,?,?,?,?,?)", [title, severity, "high", ["T1059"], narrative, ids, status])


@pytest.fixture
def case(tmp_path):
    c = Case.open(tmp_path, "case-1")
    store = open_store(c.db_path)
    _rows(tmp_path / "rows.jsonl")
    load_rows(store, tmp_path / "rows.jsonl", "E001", "evtx")
    store.close()
    return c


@pytest.fixture
def con(case):
    c = open_agent_store(case.db_path)
    yield c
    c.close()


MANIFEST = Manifest([
    EvidenceItem("E001", Path("C:/secret/dir/a.evtx"), kind="evtx", sha256="abc", status="pending"),
    EvidenceItem("E002", Path("C:/secret/dir/b.bin"), kind="unknown", status="unsupported", notes=["no parser"]),
    EvidenceItem("E003", Path("C:/secret/dir/c.img"), kind="raw_disk", status="encrypted", notes=["bitlocker"]),
])
DONE = AgentResult("done", "All good", 3)


def test_verifier_rejects_missing_ids(con):
    _finding(con, "bad", [1, 999999])
    _finding(con, "empty", [])
    _finding(con, "good", [1, 2])
    s = verify_findings(con)
    assert (s.verified, s.rejected) == (1, 2)
    notes = dict(con.execute("SELECT title, verify_note FROM findings").fetchall())
    assert notes["bad"] == "rejected: missing event ids [999999]"
    assert notes["empty"] == "rejected: no event ids"
    assert notes["good"] == "no checkable claims"  # narrative "n" names nothing checkable


def test_verifier_idempotent(con):
    _finding(con, "good", [1])
    _finding(con, "old-rej", [1], status="rejected")
    assert verify_findings(con).verified == 1
    s = verify_findings(con)  # verified findings are re-checked each run; rejected ones stay
    assert (s.verified, s.rejected) == (1, 0)
    assert con.execute("SELECT status FROM findings WHERE title='old-rej'").fetchone()[0] == "rejected"


def test_report_excludes_rejected_and_lists_limitations(case, con):
    _finding(con, "Verified finding", [1, 2])
    _finding(con, "Rejected finding title", [999999])
    verify_findings(con)
    paths = write_report(case, MANIFEST, [StepRecord("E001", "hayabusa", "failed", ["no EVTX to scan"])],
                         AgentResult("model_error", "", 3, "429"), con, extra_limitations=["missing dep X"])
    assert {p.name for p in paths} == {"report.md", "findings.json", "timeline.csv"}
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    assert md.startswith("# DFIR Report")
    assert "no EVTX to scan" in md and "model_error: 429" in md
    findings_sec = md.split("## Findings")[1].split("\n## ")[0]
    assert "Rejected finding title" not in findings_sec
    assert "Rejected finding title" not in md.split("## Executive summary")[1].split("\n## ")[0]
    assert "missing dep X" in md and "no parser" in md and "bitlocker" in md
    assert "a.evtx" in md and "secret" not in md
    assert "pending" in md  # md5 None
    assert "Rule One" in md
    assert "rejected" in md.lower()
    data = json.loads((case.report_dir / "findings.json").read_text(encoding="utf-8"))
    assert len(data) == 1 and data[0]["events"]
    assert data[0]["events"][0]["ts_utc"].startswith("2024-01-01")
    rows = list(csv.DictReader((case.report_dir / "timeline.csv").open(encoding="utf-8", newline="")))
    assert [r["ts_utc"] for r in rows] == sorted(r["ts_utc"] for r in rows)
    assert rows[0]["finding_ids"]


def test_limitations_roll_up_unsupported_per_kind_and_skip_listed():
    from dfir.report.markdown import _limitations
    items = [EvidenceItem(f"E{n:03d}", Path(f"C:/x/f{n}.bin"), kind="unknown", status="unsupported")
             for n in range(1, 6)]
    items += [EvidenceItem("E010", Path("C:/x/readme.txt"), kind="text_document", status="listed"),
              EvidenceItem("E011", Path("C:/x/p.zip"), kind="archive", status="unpacked"),
              EvidenceItem("E012", Path("C:/x/one.dat"), kind="mystery", status="unsupported", notes=["n"]),
              EvidenceItem("E013", Path("C:/x/k.img"), kind="raw_disk", status="encrypted", notes=["bl"])]
    lims = _limitations(Manifest(items), [], AgentResult("done", "x", 1), 0, [])
    assert "5 files of kind unknown unsupported (see the evidence register)" in lims
    assert any(l.startswith("Evidence E012 (one.dat) unsupported") for l in lims)
    assert any(l.startswith("Evidence E013") and "encrypted" in l for l in lims)
    assert len(lims) == 3  # nothing for the listed text document or the unpacked archive


def test_ordering_by_severity_then_ts(case, con):
    _finding(con, "Low one", [1], severity="low")
    _finding(con, "Crit late", [1], severity="critical")
    _finding(con, "Crit early", [2], severity="critical")
    verify_findings(con)
    write_report(case, MANIFEST, [], DONE, con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    assert md.index("Crit early") < md.index("Crit late") < md.index("Low one")


def test_html_is_escaped(case, con):
    _finding(con, "T", [1], narrative="<script>alert(1)</script> | x")
    verify_findings(con)
    write_report(case, MANIFEST, [], AgentResult("done", "<iframe src=x>", 1), con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    assert "<script" not in md and "<iframe" not in md and "<b>" not in md
    assert "&lt;script&gt;" in md


def test_no_findings(case, con):
    write_report(case, MANIFEST, [], DONE, con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    assert "No verified findings." in md
    assert json.loads((case.report_dir / "findings.json").read_text(encoding="utf-8")) == []


def test_lead_skipped_and_empty_text(case, con):
    write_report(case, MANIFEST, [], AgentResult("skipped", "", 0, "no data loaded"), con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    assert "skipped" in md and "no data loaded" in md


def test_csv_formula_injection_neutralised(case, con):
    store_msgs = ["=cmd|' /C calc'!A0", "+1", "-1", "@x", "\tx"]
    con.execute("UPDATE events SET message = '=cmd|'' /C calc''!A0', \"user\" = '@bob' WHERE id = 1")
    _finding(con, "T", [1, 2])
    verify_findings(con)
    write_report(case, MANIFEST, [], DONE, con)
    rows = list(csv.DictReader((case.report_dir / "timeline.csv").open(encoding="utf-8", newline="")))
    msgs = {r["message"] for r in rows}
    assert "'=cmd|' /C calc'!A0" in msgs and "=cmd|' /C calc'!A0" not in msgs
    assert any(r["user"] == "'@bob" for r in rows)
    data = json.loads((case.report_dir / "findings.json").read_text(encoding="utf-8"))
    assert any(e["message"].startswith("=cmd") for e in data[0]["events"])  # fidelity kept
    assert store_msgs


def test_locked_target_falls_back(case, con, monkeypatch):
    import os as _os
    _finding(con, "T", [1])
    verify_findings(con)
    real = _os.replace

    def fake(src, dst, *a, **k):
        if str(dst).endswith("timeline.csv"):
            raise PermissionError("locked")
        return real(src, dst, *a, **k)

    monkeypatch.setattr("dfir.report.markdown.os.replace", fake)
    monkeypatch.setattr("dfir.report.markdown.time.sleep", lambda s: None)
    paths = write_report(case, MANIFEST, [], DONE, con)
    names = sorted(p.name for p in paths)
    assert len(paths) == 3 and "report.md" in names and "findings.json" in names
    assert any(n.startswith("timeline-") and n.endswith(".csv") for n in names)
    assert not list(case.report_dir.glob("*.tmp"))


def test_markdown_cannot_be_forged(case, con):
    _finding(con, "Title\n## Forged", [1], narrative="line1\n## Fake heading\n| a | b |")
    verify_findings(con)
    write_report(case, MANIFEST, [], AgentResult("done", "sum\n## Evil", 1), con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    assert "\n## Fake heading" not in md and "\n## Evil" not in md and "\n## Forged" not in md
    assert "> ## Fake heading" in md


def test_verified_finding_rechecked_when_events_vanish(case, con):
    # Regression (I3): a reloaded step changes event ids; a previously verified finding
    # must be re-checked (and rejected), not left verified with no resolvable events.
    _finding(con, "Was fine", [1, 2])
    assert verify_findings(con).verified == 1
    con.execute("DELETE FROM events WHERE id = 2")
    s = verify_findings(con)
    assert (s.verified, s.rejected) == (0, 1)
    st, note = con.execute("SELECT status, verify_note FROM findings").fetchone()
    assert st == "rejected" and "[2]" in note and "previously verified" in note


def test_report_survives_verified_finding_without_events(case, con):
    # Regression (I3): f["events"][0] raised IndexError -> no report at all.
    _finding(con, "Has events", [1], severity="high", status="verified")
    _finding(con, "No events left", [999999], severity="high", status="verified")
    write_report(case, MANIFEST, [], DONE, con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    assert md.index("Has events") < md.index("No events left")


def test_markdown_links_and_images_neutralised(case, con):
    # M5: LLM-derived text must not embed remote images (beacons) or live links.
    _finding(con, "See ![x](http://evil/t.png)", [1],
             narrative="Look ![beacon](https://evil/p.gif) and [click](http://evil/) [r]: http://e")
    verify_findings(con)
    write_report(case, MANIFEST, [], AgentResult("done", "![b](http://evil/s.png)", 1), con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    import re
    assert not re.search(r"(?<!\\)\[[^\]]*(?<!\\)\]\(", md)  # no unescaped [text](url)
    assert "![" not in md and "](http" not in md.replace("\\](http", "")
    assert "beacon" in md and "evil/p.gif" in md  # content kept, only neutralised


# --- Task 4: reporting activity logging ---------------------------------------------------

from dfir.activity import ActivityLog  # noqa: E402


def _activity(case):
    out = []
    for ln in (case.dir / "logs" / "activity.jsonl").read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out


def test_verifier_logs_decisions(case, con):
    _finding(con, "good", [1])
    _finding(con, "bad", [1, 999999])
    act = ActivityLog(case.dir, "RUN1")
    verify_findings(con, act)
    recs = [r for r in _activity(case) if r["kind"] == "finding_verified"]
    assert len(recs) == 2 and all(r["actor"] == "system:verifier" and r["phase"] == "reporting" for r in recs)
    good, bad = recs
    assert good["status"] == "done" and good["details"]["decision"] == "verified"
    assert good["details"]["missing_ids"] == [] and good["details"]["finding_id"]
    assert bad["status"] == "failed" and bad["details"]["decision"] == "rejected"
    assert bad["details"]["missing_ids"] == [999999] and "missing" in bad["details"]["verify_note"]


def test_report_files_logged_with_formats(case, con):
    _finding(con, "T", [1])
    verify_findings(con)
    act = ActivityLog(case.dir, "RUN1")
    seqs = {}
    paths = write_report(case, MANIFEST, [], DONE, con, activity=act, seqs=seqs)
    recs = [r for r in _activity(case) if r["kind"] == "artifact_written"]
    assert len(recs) == 3
    fm = {r["outputs"][0]["file"]: r["outputs"][0] for r in recs}
    assert fm["report.md"]["format"] == "md" and fm["findings.json"]["format"] == "json"
    assert fm["timeline.csv"]["format"] == "csv" and all(o["sha256"] for o in fm.values())
    assert all(r["actor"] == "system:report" and r["action"] == "write" for r in recs)
    assert set(seqs) == set(paths) and all(isinstance(v, int) for v in seqs.values())


def test_report_locked_fallback_logged(case, con, monkeypatch):
    import os as _os
    _finding(con, "T", [1])
    verify_findings(con)
    real = _os.replace

    def fake(src, dst, *a, **k):
        if str(dst).endswith("timeline.csv"):
            raise PermissionError("locked")
        return real(src, dst, *a, **k)

    monkeypatch.setattr("dfir.report.markdown.os.replace", fake)
    monkeypatch.setattr("dfir.report.markdown.time.sleep", lambda s: None)
    act = ActivityLog(case.dir, "RUN1")
    write_report(case, MANIFEST, [], DONE, con, activity=act)
    recs = [r for r in _activity(case) if r["kind"] == "artifact_written"]
    fb = [r for r in recs if r["outputs"][0]["file"].startswith("timeline-")]
    assert len(fb) == 1 and fb[0]["outputs"][0]["format"] == "csv"
    assert fb[0]["details"]["fallback_from"].endswith("timeline.csv")
    assert all(not (r.get("details") or {}).get("fallback_from") for r in recs if r not in fb)


def test_no_activity_report_unchanged(case, con):
    _finding(con, "T", [1])
    assert verify_findings(con).verified == 1
    assert len(write_report(case, MANIFEST, [], DONE, con)) == 3
    assert not (case.dir / "logs" / "activity.jsonl").exists()


# --- Task 1 (H1): honest executive summary -------------------------------------------------

def test_summary_lists_only_verified_findings_and_narrative_is_unverified(case, con):
    _finding(con, "Verified one", [1], severity="critical")
    _finding(con, "Rejected one", [999999], severity="high")
    verify_findings(con)
    write_report(case, MANIFEST, [], AgentResult("done", "Lead says the attacker used 198.51.100.9", 1), con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    summary = md.split("## Executive summary")[1].split("\n## ")[0]
    assert "Verified one" in summary and "critical" in summary
    assert "Rejected one" not in summary and "198.51.100.9" not in summary
    assert "## Lead agent narrative (unverified)" in md
    narrative = md.split("## Lead agent narrative (unverified)")[1].split("\n## ")[0]
    assert "198.51.100.9" in narrative


def test_summary_without_verified_findings(case, con):
    write_report(case, MANIFEST, [], DONE, con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    summary = md.split("## Executive summary")[1].split("\n## ")[0]
    assert "No verified findings" in summary and "All good" not in summary


def test_rejected_findings_appendix_and_limitation_text(case, con):
    _finding(con, "Verified one", [1])
    _finding(con, "Bogus <b>claim</b>", [1], severity="critical", narrative="to 198.51.100.9")
    _finding(con, "Ghost", [999999], severity="low")
    verify_findings(con)
    write_report(case, MANIFEST, [], AgentResult("done", "x", 1), con)
    md = (case.report_dir / "report.md").read_text(encoding="utf-8")
    app = md.split("## Rejected by verifier")[1].split("\n## ")[0]
    assert "Bogus" in app and "critical" in app and "198.51.100.9" in app  # verify_note names the claim
    assert "Ghost" in app and "missing event ids" in app
    assert "<b>" not in app  # escaped
    assert "Verified one" not in app
    lim = md.split("## Limitations")[1]
    assert "2 finding(s) rejected" in lim and "claims not found" in lim


def test_no_rejected_appendix_when_none_rejected(case, con):
    _finding(con, "Verified one", [1])
    verify_findings(con)
    write_report(case, MANIFEST, [], AgentResult("done", "x", 1), con)
    assert "Rejected by verifier" not in (case.report_dir / "report.md").read_text(encoding="utf-8")
