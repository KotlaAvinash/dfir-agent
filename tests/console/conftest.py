"""Synthetic case builder for the console tests; built only through the real writers."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from dfir.activity import ActivityLog, describe_file
from dfir.custody import Custody
from dfir.store.schema import open_store

RUN_ID = "20261204T100000Z"
SHA_E001 = "a" * 64
MD5_E001 = "b" * 32
LEAD = "agent:lead"
VERIFY_NOTE_2 = "rejected: missing event ids [999]"


@pytest.fixture
def case_root(tmp_path: Path) -> Path:
    root = tmp_path / "cases"
    root.mkdir()
    return root


def _write_activity(case_dir: Path, *, finished: bool) -> int:
    """Write the activity records; returns the seq of the hash finish record."""
    log = ActivityLog(case_dir, RUN_ID)
    log.event("system", "run_started", "system:cli", "run", message=f"run {RUN_ID}",
              details={"case": case_dir.name, "evidence": ["E001.E01", "E002.csv"]})

    # identification
    ph = log.start("identification", "phase_started", "system:cli", "identification")
    for eid in ("E001", "E002"):
        log.event("identification", "step_finished", "system:intake", "identify", evidence_id=eid,
                  inputs=[{"path": f"/synthetic/{eid}", "evidence_id": eid}],
                  details={"kind": "ewf" if eid == "E001" else "csv"}, message=f"identified {eid}")
    ph.finish("done", details={"items": 2, "routed": 2})

    # preservation
    ph = log.start("preservation", "phase_started", "system:cli", "preservation")
    act = log.start("preservation", "step_started", "tool:dfir-hash", "hash", evidence_id="E001",
                    tool="dfir-hash", tool_version="1", inputs=[{"path": "/synthetic/E001.E01", "evidence_id": "E001"}],
                    message="hash E001.E01")
    hash_seq = act.finish("done", details={"bytes": 1234, "sha256": SHA_E001, "md5": MD5_E001, "segments": 1})
    ph.finish("done")

    # examination
    exam = log.start("examination", "phase_started", "system:cli", "examination")
    parsed = case_dir / "03_parsed" / "E001"
    parsed.mkdir(parents=True, exist_ok=True)
    csv = parsed / "hayabusa.csv"
    csv.write_text("ts,rule\n2026-12-02T10:00:00Z,r1\n", encoding="utf-8")
    tool_log = log.tool_log_path("E001", "hayabusa")
    tool_log.write_text("".join(f"hayabusa line {i}\n" for i in range(1, 71)), encoding="utf-8")
    hay = log.start("examination", "step_started", "tool:hayabusa", "hayabusa", evidence_id="E001",
                    inputs=[{"path": "/synthetic/E001.E01", "evidence_id": "E001"}])
    if finished:
        hay.finish("done", tool="hayabusa", tool_version="4.5.1", command=["hayabusa", "csv-timeline", "-f", "E001"],
                   outputs=[describe_file(csv, "csv", rows=3), describe_file(tool_log, "text")],
                   details={"rows_loaded": 3, "notes": [], "timeout_s": 3600})
    bad = log.start("examination", "step_started", "tool:dissect", "dissect_windows", evidence_id="E001")
    bad.finish("failed", error="dissect failed: unsupported filesystem")
    log.event("examination", "step_finished", "tool:evtx", "evtx_parse", evidence_id="E001",
              message="reused from earlier run")
    if finished:
        exam.finish("done")

    # analysis
    ana = log.start("analysis", "phase_started", "system:cli", "analysis")
    agent = log.start("analysis", "agent_started", LEAD, "run", details={"model": "fake-model", "max_steps": 60})
    log.event("analysis", "agent_step", LEAD, "turn", message="plan",
              details={"step": 1, "stop": "tool_use", "usage": {"input": 10, "output": 5}, "text": "Looking for lsass."})
    log.event("analysis", "agent_tool_call", LEAD, "sql",
              details={"arguments": {"query": "select * from events"}, "result_chars": 42, "result": "3 rows"})
    log.event("analysis", "agent_tool_call", LEAD, "sql", status="failed",
              details={"arguments": {"query": "select nope"}, "result_chars": 9, "result": "no column"})
    log.event("analysis", "finding_recorded", LEAD, "record_finding",
              details={"finding_id": 1, "title": "LSASS credential dump", "severity": "high",
                       "confidence": "high", "event_ids": [1, 2], "mitre": ["T1003.001"], "round": 1})
    log.event("analysis", "finding_recorded", LEAD, "record_finding",
              details={"finding_id": 2, "title": "Unsupported claim", "severity": "medium",
                       "confidence": "low", "event_ids": [3, 999], "mitre": [], "round": 1})
    log.event("analysis", "agent_step", LEAD, "turn", message="done",
              details={"step": 2, "stop": "end_turn", "usage": {"input": 20, "output": 8}, "text": "Finished."})
    agent_log = log.agent_log_path("lead")
    agent_log.write_text("--- step 1\n  text: Looking for lsass.\n--- step 2\n  text: Finished.\n", encoding="utf-8")
    if finished:
        agent.finish("done", outputs=[describe_file(agent_log, "text")],
                     details={"model": "fake-model", "max_steps": 60})
    ana.finish("done")

    # reporting
    rep = log.start("reporting", "phase_started", "system:cli", "reporting")
    log.event("reporting", "finding_verified", "system:verifier", "verify", status="done",
              details={"finding_id": 1, "decision": "verified", "verify_note": "", "missing_ids": []})
    log.event("reporting", "finding_verified", "system:verifier", "verify", status="failed",
              details={"finding_id": 2, "decision": "rejected", "verify_note": VERIFY_NOTE_2,
                       "missing_ids": [999]})
    rep.finish("done")
    if finished:
        log.event("system", "run_finished", "system:cli", "run", status="done", details={"exit_code": 0})
    return hash_seq


def _write_db(case_dir: Path) -> None:
    con = open_store(case_dir / "_system" / "case.duckdb")
    try:
        rows = [
            (1, "2026-12-02 10:00:00", "WS01", "alice", "evtx", "process_create",
             "lsass.exe opened by procdump.exe", "evtx:1", "Security.evtx", "E001"),
            (2, "2026-12-02 10:01:00", "WS01", "alice", "evtx", "logon", "interactive logon", "evtx:2",
             "Security.evtx", "E001"),
            (3, "2026-12-02 10:02:00", "WS02", "bob", "csv", "network", "outbound connection", "csv:3",
             "export.csv", "E002"),
        ]
        for r in rows:
            con.execute("INSERT INTO events(id, ts_utc, host, user, artifact, event_type, message, raw_ref, "
                        "source_file, evidence_id) VALUES (?,?,?,?,?,?,?,?,?,?)", list(r))
        con.execute("INSERT INTO findings(id, agent, title, severity, confidence, mitre, narrative, event_ids, "
                    "status, round, verify_note) VALUES (1,'lead','LSASS credential dump','high','high',"
                    "['T1003.001'],'Procdump read lsass memory on WS01.',[1,2],'verified',1,NULL)")
        con.execute("INSERT INTO findings(id, agent, title, severity, confidence, mitre, narrative, event_ids, "
                    "status, round, verify_note) VALUES (2,'lead','Unsupported claim','medium','low',"
                    "[],'Cites an event that does not exist.',[3,999],'rejected',1,?)", [VERIFY_NOTE_2])
    finally:
        con.close()


def add_agent_run(case_dir: Path, run_id: str, *, finished: bool = True) -> None:
    """Append a second run in which the lead agent runs again (one thought, one finding)."""
    log = ActivityLog(case_dir, run_id)
    log.event("system", "run_started", "system:cli", "run", message=f"run {run_id}",
              details={"case": case_dir.name, "evidence": []})
    ana = log.start("analysis", "phase_started", "system:cli", "analysis")
    agent = log.start("analysis", "agent_started", LEAD, "run", details={"model": "fake-model-2", "max_steps": 30})
    log.event("analysis", "agent_step", LEAD, "turn", message="second look",
              details={"step": 1, "stop": "end_turn", "text": "Second run thought."})
    if finished:
        agent.finish("done", details={"model": "fake-model-2", "max_steps": 30})
        ana.finish("done")
        log.event("system", "run_finished", "system:cli", "run", status="done", details={"exit_code": 0})


def make_case(root: Path, name: str = "case-a", *, finished: bool = True, with_db: bool = True) -> Path:
    case_dir = (Path(root) / name)
    case_dir.mkdir(parents=True, exist_ok=True)
    case_dir = case_dir.resolve()
    (case_dir / "00_brief").mkdir(exist_ok=True)
    (case_dir / "00_brief" / "brief.md").write_text("Synthetic brief.", encoding="utf-8")
    (case_dir / "case.json").write_text(json.dumps({"layout": 2, "case": name}), encoding="utf-8")

    hash_seq = _write_activity(case_dir, finished=finished)

    custody = Custody(case_dir / "01_evidence" / "custody.log")
    custody.record("hash", tool="dfir-hash", tool_version="1", args=["E001.E01"], evidence_id="E001",
                   sha256=SHA_E001, md5=MD5_E001, activity_seq=hash_seq)
    custody.record("case_opened", tool="dfir", args=[name])

    state = case_dir / "_system" / "state"
    (state / "secrets").mkdir(parents=True, exist_ok=True)
    (state / "secrets" / "Q9").write_text("pw", encoding="utf-8")
    questions = [
        {"id": "Q1", "kind": "confirm_log_type", "evidence_id": "E002", "label": "Synthetic CSV export",
         "text": "E002 looks like a generic CSV (62%). Is that right?",
         "samples": ["ts,host", "2026-12-02,WS02"], "guesses": [{"profile": "generic_csv", "score": 0.62}],
         "status": "open", "answer": None, "answered_utc": None, "applied": False},
        {"id": "Q2", "kind": "host", "evidence_id": "E002", "label": "Synthetic CSV export",
         "text": "Which host does E002 come from?", "samples": [], "guesses": [], "status": "answered",
         "answer": "WS02", "answered_utc": "2026-12-04T10:05:00.000Z", "applied": True},
    ]
    (state / "questions.json").write_text(json.dumps({"questions": questions}), encoding="utf-8")

    def item(eid, status, kind, **kw):
        base = {"evidence_id": eid, "path": f"/synthetic/{eid}", "segments": [], "kind": kind,
                "encrypted": False, "size": 1234, "mtime_ns": 0, "sha256": None, "md5": None,
                "playbook": None, "status": status, "notes": [], "label": None, "host": None, "os": None,
                "filesystems": [], "probed": False}
        base.update(kw)
        return base
    manifest = {"items": [
        item("E001", "pending", "ewf", sha256=SHA_E001, md5=MD5_E001, playbook="windows_disk", host="WS01",
             os="windows", filesystems=["ntfs"], probed=True),
        item("E002", "listed", "log_source", label="Synthetic CSV export"),
        item("E003", "missing", "unknown"),
    ]}
    (case_dir / "_system" / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    if with_db:
        _write_db(case_dir)
    return case_dir
