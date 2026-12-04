# Console Plan A — Activity Log and Per-Phase Logs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every action a `dfir run` performs is recorded with timestamps, actor, tool/version, command, inputs and every output (path, folder, file, format, size, SHA-256, rows). The record goes to one master `activity.jsonl` and to five per-phase log folders, with CSV/Markdown/zip exports at run end.

**Architecture:** A single `ActivityLog` object owned by the main process writes every record. Each record goes to the master log, to its phase's `phase.jsonl`, and as a human-readable block to its phase's `phase.log`. Parser child processes never write logs. Instead they return `StepOutput.outputs` (already hashed in the child) and an optional raw tool log, and the runner records them. The agent loop, toolbox, verifier and report writer take an optional `activity` argument, so existing callers and tests keep working.

**Tech Stack:** Python 3.12 stdlib (json, csv, zipfile, hashlib, threading), the existing `dfir` package, pytest.

**Spec:** `docs/superpowers/specs/2026-12-04-analyst-console-design.md` (§5.1 activity log, §5.1a per-phase logs, §5.4 changes to existing code, §6a testing). This is plan A of three. Plan B covers the orchestrator, run lock, case data service and console server; plan C covers the front end and desktop window. Both come later.

## Global Constraints

- Master log: `cases/<case>/activity.jsonl`, append-only JSON lines, UTF-8, `\n`, one record per line, `fsync` per record.
- Record fields, exactly: `seq, action_id, run_id, ts_start, ts_end, duration_s, phase, kind, actor, action, evidence_id, tool, tool_version, command, inputs, outputs, status, message, error, details`.
  - `action_id` is the `seq` of the action's start record. An instantaneous event uses its own seq.
- `phase` ∈ `identification, preservation, examination, analysis, reporting, system`.
- `kind` ∈ `phase_started, phase_finished, step_started, step_finished, agent_started, agent_step, agent_tool_call, finding_recorded, finding_verified, artifact_written, stage_failed, case_opened, run_started, run_finished, interrupted`.
- `status` ∈ `started, done, partial, failed, skipped, interrupted`.
- An output object is `{path, folder, file, format, size_bytes, sha256, rows}`. `path` and `folder` are absolute. `format` is declared by the writer, never guessed, except in the inventory fallback, which also sets `"undeclared": true`.
- Phase folders, exactly: `logs/1-identification`, `logs/2-preservation`, `logs/3-examination` (+ `tools/`), `logs/4-analysis` (+ `agents/`), `logs/5-reporting`. Each holds `phase.log` and `phase.jsonl`. `system`-phase records go to the master log only.
- Tool logs are named `logs/3-examination/tools/<evidence_id>-<step_id>-<run_id>.log`. Agent logs are named `logs/4-analysis/agents/<agent>-<run_id>.log`.
- Exports at run end, in `report/`: `activity_log.csv` (one row per output file, or one row with empty output columns), `activity_log.md` (a chronological table per phase), and `phase_logs.zip` (all of `logs/`, hashed and logged).
- `run_id` = UTC `YYYYMMDDTHHMMSSZ` of run start, with a `-N` suffix if it collides with an existing run_id in the log.
- `seq` continues across runs of the same case. It never restarts at 1 when a log exists.
- `custody.log` lines gain `activity_seq`.
- **Logging must never abort a run.** A failed log write goes to stderr, and the run appends a limitation `activity log write failed: <err>` (once per run).
- Evidence-derived and LLM-derived text written to `phase.log` is indented under its field, so a newline cannot forge a new block header.
- DuckDB 2.0.1: `con.execute(sql).fetchone()`. Windows host, paths may contain spaces, pathlib only.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A run that crashes mid-action** leaves start records without a finish. The next run's `ActivityLog` must write an `interrupted` record for each one, so no action looks "running" forever (Task 1).
2. **Rerunning the same case** must continue `seq`, use a new `run_id`, and append to the phase logs under a run header, never overwrite them (Task 1, Task 5).
3. **Huge or non-UTF-8 tool output:** the tool log copy streams the file, decodes the phase.log tail with `errors="replace"`, and keeps the full raw file (Task 3).
4. **Disk full or a locked log file:** a log write failure leaves the run continuing, with one limitation line (Task 1).
5. **An unlogged file in the case directory:** the inventory at run end catches it, marks it `undeclared`, and the completeness test fails on any undeclared file (Task 5).

---

## File Structure

```
src/dfir/activity.py            NEW  OutputFile, describe_file, ActivityLog (master + phase routing, phase.log rendering, recovery)
src/dfir/activity_export.py     NEW  export_csv, export_md, zip_phase_logs, inventory_undeclared
src/dfir/pipeline/base.py       MOD  StepOutput.outputs, StepOutput.log_file
src/dfir/pipeline/runner.py     MOD  child describes outputs; parent logs step_started/finished, copies tool logs
src/dfir/parsers/*.py           MOD  declare outputs (+ dissect.log for Dissect)
src/dfir/agents/loop.py         MOD  optional activity + agent_name → agent records + readable agent log
src/dfir/agents/tools.py        MOD  optional activity → finding_recorded
src/dfir/agents/lead.py         MOD  pass activity through
src/dfir/verify/deterministic.py MOD optional activity → finding_verified
src/dfir/report/markdown.py     MOD  optional activity → artifact_written per report file
src/dfir/cli.py                 MOD  run_id, ActivityLog, phase boundaries, identification/preservation detail, exports
tests/test_activity.py, tests/test_activity_export.py, tests/test_activity_e2e.py  NEW
```

---

### Task 1: ActivityLog core

**Files:**
- Create: `src/dfir/activity.py`
- Test: `tests/test_activity.py`

**Interfaces:**
- Produces:
  - `PHASE_DIRS: dict[str, str]` = `{"identification": "1-identification", "preservation": "2-preservation", "examination": "3-examination", "analysis": "4-analysis", "reporting": "5-reporting"}`
  - `@dataclass OutputFile(path: str, folder: str, file: str, format: str, size_bytes: int | None, sha256: str | None, rows: int | None = None)` with `to_dict()`. It must be picklable, because it crosses from the child process.
  - `describe_file(path: Path, format: str, rows: int | None = None) -> OutputFile`: resolves the path and streams the SHA-256 in 8 MiB chunks. A missing file gives `size_bytes=None, sha256=None`.
  - `new_run_id(existing: set[str]) -> str`
  - `class ActivityLog(case_dir: Path, run_id: str, *, on_error: Callable[[str], None] | None = None)`
    - `.start(phase, kind, actor, action, *, evidence_id=None, tool="", tool_version="", command=None, inputs=None, message="", details=None) -> Action`. Writes a `status="started"` record, with `ts_end` and `duration_s` null.
    - `Action.finish(status, *, outputs: list[OutputFile] | None = None, error=None, message=None, details=None, tail_text: str | None = None) -> int`. Writes the end record: kind start→finished (`step_started`→`step_finished`, `phase_started`→`phase_finished`; other kinds unchanged), same `action_id`, returns its seq. `tail_text` is appended to the phase.log block only.
    - `.event(phase, kind, actor, action, *, status="done", evidence_id=None, tool="", tool_version="", command=None, inputs=None, outputs=None, message="", error=None, details=None, tail_text=None) -> int`: an instantaneous record (`ts_start == ts_end`).
    - `.phase_dir(phase) -> Path` (creates it), `.tool_log_path(evidence_id, step_id) -> Path`, `.agent_log_path(agent) -> Path`.
    - `.last_seq: int`, `.run_id: str`, `.failed: bool` (true after any write error).
  - On construction: read the existing master log (if any) to set `last_seq`. For every `action_id` that has a start record but no end record, write an `interrupted` record (status `interrupted`, `error="no finish record (process ended)"`). Write a run header line `===== run <run_id> started <ts> =====` to each phase.log that already exists.
  - A `phase.log` block format, header line exactly: `[<ts_start> → <ts_end or '…'> | <duration or '…'>] <phase> · <actor> <tool_version> · <action> · <evidence_id or '-'> · <status>`. It is followed by the indented fields `command:`, `inputs:`, `outputs:` (one line each: `<path> | <format> | <size> | sha256 <hash> | rows <n>`), `message:`, `error:`, `details:` (JSON), and `tail:` (lines). Multi-line values are indented 4 spaces on every line.

- [ ] **Step 1: Write the failing tests** in `tests/test_activity.py`:

```python
def test_start_finish_routes_to_master_and_phase(tmp_path):
    log = ActivityLog(tmp_path, "20261204T101230Z")
    a = log.start("examination", "step_started", "tool:hayabusa", "scan_evtx",
                  evidence_id="E001", tool="hayabusa", tool_version="4.5.1", command=["hayabusa.exe", "x y"])
    f = tmp_path / "out file.csv"; f.write_text("a,b\n1,2\n")
    seq = a.finish("done", outputs=[describe_file(f, "csv", rows=1)], tail_text="line1\nline2")
    master = [json.loads(l) for l in (tmp_path / "activity.jsonl").read_text().splitlines()]
    assert [r["kind"] for r in master] == ["step_started", "step_finished"]
    assert master[1]["action_id"] == master[0]["seq"] and master[1]["seq"] == seq
    o = master[1]["outputs"][0]
    assert o["format"] == "csv" and o["rows"] == 1 and o["file"] == "out file.csv"
    assert o["sha256"] == hashlib.sha256(b"a,b\n1,2\n").hexdigest() and Path(o["path"]).is_absolute()
    ph = tmp_path / "logs" / "3-examination"
    assert len((ph / "phase.jsonl").read_text().splitlines()) == 2
    text = (ph / "phase.log").read_text(encoding="utf-8")
    assert "examination · tool:hayabusa 4.5.1 · scan_evtx · E001 · done" in text and "line2" in text

def test_system_phase_only_in_master(tmp_path): ...       # no logs/ folder for phase "system"
def test_seq_continues_and_interrupted_recovered(tmp_path):
    a = ActivityLog(tmp_path, "r1"); a.start("examination", "step_started", "tool:x", "run")  # never finished
    b = ActivityLog(tmp_path, "r2")
    recs = [json.loads(l) for l in (tmp_path / "activity.jsonl").read_text().splitlines()]
    assert recs[-1]["kind"] == "interrupted" and recs[-1]["action_id"] == recs[0]["seq"]
    assert b.event("system", "run_started", "system:dfir", "run") == recs[-1]["seq"] + 1
    assert "===== run r2 started" in (tmp_path / "logs/3-examination/phase.log").read_text()
def test_newline_in_message_cannot_forge_header(tmp_path):
    log = ActivityLog(tmp_path, "r"); log.event("analysis", "agent_step", "agent:lead", "think",
        message="ok\n[2026-01-01T00:00:00Z → x | 1s] analysis · forged")
    lines = (tmp_path / "logs/4-analysis/phase.log").read_text().splitlines()
    assert sum(l.startswith("[") for l in lines) == 1
def test_write_failure_does_not_raise(tmp_path, monkeypatch):
    errs = []; log = ActivityLog(tmp_path, "r", on_error=errs.append)
    monkeypatch.setattr(log, "_append", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    log.event("system", "run_started", "system:dfir", "run")
    assert log.failed and errs and "disk full" in errs[0]
def test_describe_file_streams_and_missing(tmp_path): ...   # missing → size/sha None; 20 MB file hashed correctly
def test_new_run_id_suffix(): assert new_run_id({"20261204T101230Z"}) ...  # collision → "-2"
```

- [ ] **Step 2:** Run `.venv\Scripts\python.exe -m pytest tests/test_activity.py -v` → FAIL (module missing).
- [ ] **Step 3:** Implement `src/dfir/activity.py`. All writes go through one `_append(path, line)` under a `threading.Lock`, opened `"a"`, `encoding="utf-8"`, `newline="\n"`, then `flush` + `os.fsync`. Each record is written to the master log, then to the phase jsonl, then the block to `phase.log`. Any exception sets `failed`, calls `on_error(msg)` (default: print to stderr), and is swallowed.
- [ ] **Step 4:** Run the tests → PASS.
- [ ] **Step 5:** Commit `feat: activity log core with per-phase routing`.

---

### Task 2: Run, identification and preservation logging in the CLI

**Files:**
- Modify: `src/dfir/cli.py` (the `run` command), `src/dfir/custody.py` (no change needed; `activity_seq` goes through `**extra`)
- Test: `tests/test_activity_e2e.py` (new; reuses the fixtures and patterns of `tests/test_cli_e2e.py`: fake parsers, `make_router` and `fix_missing` monkeypatched)

**Interfaces:**
- Consumes: Task 1 `ActivityLog`, `new_run_id`, `describe_file`.
- Produces (used by Tasks 3–5): inside `run`, `activity: ActivityLog` is created right after `Case.open`, with `run_id` from `new_run_id(existing run_ids in activity.jsonl)` and `on_error` appending to `limitations` once. Phase boundaries come from `activity.start("<phase>", "phase_started", "system:dfir", "<phase>")` and `.finish(...)`, with the stage mapping below.

| Stages | Phase | Phase record finished with |
|---|---|---|
| `case`, `deps` | `system` | events `case_opened`, `run_started` |
| `intake` | `identification` | `details={"items": n, "routed": n, "unsupported": n, "encrypted": n}` |
| `hash` (intake hashing) | `preservation` | (stays open) |
| `pipeline` | `examination` | Pipeline `hash` steps are logged under `preservation` by Task 3. The preservation phase record is finished after the pipeline returns. |
| `lead` | `analysis` | |
| `verify`, `report`, exports | `reporting` | |

- **Identification detail:** one `event("identification", "step_finished", "system:intake", "identify", evidence_id=…)` per manifest item. `details` = `{kind, encrypted, notes, os_hint?, playbook, status, size, segments:[names]}`, and `message` = `"<file> → <kind> → <playbook or reason>"`. The manifest save is an `artifact_written` event with `outputs=[describe_file(manifest_path, "json")]`.
- **Preservation detail** for intake-hashed items: `start("preservation", "step_started", "tool:dfir-hash", "hash", evidence_id=…, inputs=[{path, evidence_id}…segments])`, finished with `details={"bytes": size, "sha256", "md5", "segments": n}`. Evidence-changed items get an `event("preservation", "artifact_written", …, action="evidence_changed", details={old_size?, new_size, mtime_ns})`.
- **Custody:** every `custody.record(...)` call in `cli.py` passes `activity_seq=<seq of the matching activity record>`.
- **Stage failure** (in `stage()`): `event(<stage's phase>, "stage_failed", "system:dfir", name, status="failed", error=...)`.
- **End of run:** `event("system", "run_finished", "system:dfir", "run", status="done" | "failed", details={"exit_code"})`. It is written in a `finally`, so it lands even when `typer.Exit(1)` is raised.

- [ ] **Step 1: Write the failing tests** in `tests/test_activity_e2e.py`:

```python
def test_phases_and_identification_logged(run_cli_fake):   # fixture runs `dfir run` with fake parser + FakeModel
    recs = load_activity(case_dir)
    kinds = [(r["phase"], r["kind"]) for r in recs]
    for ph in ["identification", "preservation", "examination", "analysis", "reporting"]:
        assert (ph, "phase_started") in kinds and (ph, "phase_finished") in kinds
    ident = [r for r in recs if r["phase"] == "identification" and r["action"] == "identify"]
    assert ident and ident[0]["details"]["kind"] and ident[0]["details"]["playbook"] is not None
    assert recs[-1]["kind"] == "run_finished"
    for line in custody_lines(case_dir):
        assert "activity_seq" in line
def test_unsupported_item_hash_logged_under_preservation(...):  # sha256 in details, inputs list the evidence path
def test_stage_failure_is_logged(...):                          # monkeypatch run_pipeline to raise → stage_failed record, run_finished still last
def test_rerun_new_run_id_seq_continues(...):                   # two runs → two distinct run_ids, seq strictly increasing
```

- [ ] **Step 2:** Run `pytest tests/test_activity_e2e.py -v` → FAIL.
- [ ] **Step 3:** Implement the wiring in `cli.py` per the table above. Keep `_say` progress lines unchanged.
- [ ] **Step 4:** Run `pytest tests/test_activity_e2e.py tests/test_cli_e2e.py -v` → PASS (the existing CLI tests are unchanged).
- [ ] **Step 5:** Commit `feat: run, identification and preservation activity logging`.

---

### Task 3: Examination logging — step outputs, tool logs, Dissect plugin log

**Files:**
- Modify: `src/dfir/pipeline/base.py`, `src/dfir/pipeline/runner.py`, `src/dfir/parsers/hash_step.py`, `src/dfir/parsers/dissect_windows.py`, `src/dfir/parsers/hayabusa.py`
- Modify: `src/dfir/cli.py` (pass `activity` to `run_pipeline`)
- Test: `tests/pipeline/test_runner.py` (extend), `tests/parsers/test_dissect_windows.py`, `tests/parsers/test_hayabusa.py` (extend)

**Interfaces:**
- Consumes: Task 1 `OutputFile`, `describe_file`, `ActivityLog`.
- Produces:
  - `StepOutput.outputs: list[OutputFile]` (default empty) and `StepOutput.log_file: Path | None` (the tool's raw console log in the work dir).
  - Declared outputs:
    - each parser's `rows.jsonl` → `"jsonl"`, with rows = lines written;
    - Hayabusa: `hayabusa.csv` → `"csv"` (rows = detections), `hayabusa.log` → `"text"`, and `log_file=hayabusa.log`;
    - `DissectEvtxExtract`: each extracted file → `"evtx"`;
    - `DissectWindows`: a new `work_dir/dissect.log` (`"text"`, one line per plugin: `plugin=<name> records=<n> status=<ok|skipped|stopped> reason=<…>`), and `log_file=dissect.log`;
    - `hash` step: no files.
  - `run_pipeline(case, manifest, settings, con, activity: ActivityLog | None = None) -> list[StepRecord]`
    - When the child signals "started", the runner calls `activity.start(phase, "step_started", f"tool:{st.parser}", st.id, evidence_id=…, inputs=[{path: item.path, evidence_id, sha256: item.sha256}])`. Phase is `"preservation"` for parser `hash`, else `"examination"`.
    - On completion: `finish(status, outputs=out.outputs + [tool-log OutputFile], details={"rows_loaded": n, "notes": notes, "timeout_s": …}, tail_text=<last 50 lines of the copied tool log>)`, and the custody `parse`/`hash` record gets `activity_seq`. The finish also sets `tool`, `tool_version` and `command` on the record (record fields, not just details).
    - Failures and timeouts (`fail_unrun`) finish with `status="failed"` and the error.
    - Skipped steps (failed dependency) are recorded as `event(..., "step_finished", status="skipped")`.
    - After the loop: `event("examination", "artifact_written", "system:store", "db", outputs=[describe_file(case.db_path, "duckdb")])`.
  - **Hashing happens in the child.** `_child` replaces each declared `OutputFile` that lacks a `sha256` with `describe_file(...)` before sending the result. The parent never hashes step outputs.
  - **Tool-log copy (parent):** stream `out.log_file` to `activity.tool_log_path(evidence_id, step_id)` with `shutil.copyfileobj`. Read the tail as bytes and decode it with `errors="replace"`.

- [ ] **Step 1: Write the failing tests:**

```python
# tests/pipeline/test_runner.py
def test_step_records_outputs_and_tool_log(case_with_item, settings, con, tmp_path):
    act = ActivityLog(case.dir, "r1")
    run_pipeline(case, manifest, settings, con, activity=act)      # fake parser declares rows.jsonl + log_file
    recs = load_activity(case.dir)
    fin = [r for r in recs if r["kind"] == "step_finished" and r["action"] == "ok"][0]
    assert any(o["format"] == "jsonl" and o["sha256"] for o in fin["outputs"])
    assert fin["details"]["rows_loaded"] == 3
    tl = case.dir / "logs/3-examination/tools" / f"{item.evidence_id}-ok-r1.log"
    assert tl.exists() and "tail:" in (case.dir / "logs/3-examination/phase.log").read_text()
def test_timeout_and_crash_logged_failed(...)          # status failed with error text, no outputs
def test_non_utf8_tool_log_tail(...)                   # log_file containing b"\xff\xfe bad" → no exception, U+FFFD in phase.log, raw copy byte-identical
def test_hash_step_logged_under_preservation(...)
# tests/parsers/test_dissect_windows.py
def test_dissect_declares_rows_and_plugin_log(...)     # outputs formats {"jsonl","text"}, dissect.log has one line per plugin incl. skipped reason
# tests/parsers/test_hayabusa.py
def test_hayabusa_declares_csv_log_rows(...)
```

- [ ] **Step 2:** Run `pytest tests/pipeline tests/parsers -v` → the new tests FAIL.
- [ ] **Step 3:** Implement as specified. `activity=None` keeps today's behaviour exactly.
- [ ] **Step 4:** Run `pytest tests/pipeline tests/parsers -v` → PASS (old tests included). Then run the full suite once.
- [ ] **Step 5:** Commit `feat: examination logging with declared outputs and tool logs`.

---

### Task 4: Analysis and reporting logging

**Files:**
- Modify: `src/dfir/agents/loop.py`, `src/dfir/agents/tools.py`, `src/dfir/agents/lead.py`, `src/dfir/verify/deterministic.py`, `src/dfir/report/markdown.py`, `src/dfir/cli.py`
- Test: `tests/agents/test_loop.py`, `tests/agents/test_tools.py`, `tests/test_verify_report.py` (extend)

**Interfaces:**
- Consumes: Task 1 `ActivityLog`.
- Produces:
  - `run_agent(model, system, task, toolbox, max_steps, transcript, *, activity: ActivityLog | None = None, agent_name: str = "agent") -> AgentResult`. With `activity`, it writes:
    - `start("analysis", "agent_started", f"agent:{agent_name}", "run", details={"model": <bound model name>, "max_steps": n})`, finished with the AgentResult status (`done`→`done`, others→`failed`, except `max_steps`→`partial`), `details={"steps", "final_text"}`, and `outputs=[transcript jsonl ("jsonl"), agent log ("text")]`;
    - per model turn: `event("analysis", "agent_step", f"agent:{agent_name}", "turn", message=turn.text[:500], details={"step", "stop", "usage", "text": turn.text})`;
    - per tool call: `event("analysis", "agent_tool_call", f"agent:{agent_name}", call.name, status="failed" if result.is_error else "done", details={"arguments": call.arguments, "result_chars": len(content), "result": content[:2000]})`.
  - Readable agent log `activity.agent_log_path(agent_name)`: each step is written as a block with step number, model text, tool calls (name and full JSON arguments), results (as the agent saw them), usage and stop reason. It is opened in append mode and flushed per step.
  - `ToolBox(..., activity: ActivityLog | None = None)`. A successful `record_finding` writes `event("analysis", "finding_recorded", f"agent:{agent_name}", "record_finding", details={"finding_id", "title", "severity", "confidence", "event_ids", "mitre", "round"})`.
  - `run_lead(..., activity: ActivityLog | None = None)` passes it to the ToolBox and to `run_agent(agent_name="lead")`.
  - `verify_findings(con, activity: ActivityLog | None = None) -> VerifySummary`. Per finding it checks: `event("reporting", "finding_verified", "system:verifier", "verify", status="done" if verified else "failed", details={"finding_id", "decision", "verify_note", "missing_ids"})`.
  - `write_report(..., activity: ActivityLog | None = None)`. Per written file: `event("reporting", "artifact_written", "system:report", "write", outputs=[describe_file(p, fmt)])`, with fmt `md`, `json` or `csv`. For a locked-file fallback, add `details={"fallback_from": <intended path>}`.
  - `cli.py` passes `activity` to `run_lead`, `verify_findings` and `write_report`.

- [ ] **Step 1: Write the failing tests:**

```python
def test_agent_records_steps_tool_calls_and_logs(...):   # FakeModel tool_use(sql)→end; activity given
    recs = load_activity(case_dir); kinds = [r["kind"] for r in recs]
    assert kinds.count("agent_step") == 2 and kinds.count("agent_tool_call") == 1
    started = [r for r in recs if r["kind"] == "agent_started"]
    assert len(started) == 2 and started[-1]["status"] == "done"   # start + finish records
    alog = case_dir / "logs/4-analysis/agents" / f"lead-{run_id}.log"
    assert '"query"' in alog.read_text(encoding="utf-8")
def test_model_error_agent_finished_failed(...)
def test_record_finding_logs_finding_recorded(...)        # details carry event_ids and round
def test_verifier_logs_decisions(...)                    # one verified (done), one rejected (failed) with missing_ids
def test_report_files_logged_with_formats(...)           # {md,json,csv} each with sha256; locked fallback has fallback_from
def test_no_activity_keeps_old_behaviour(...)            # all existing call shapes still work without activity
```

- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** Run `pytest tests/agents tests/test_verify_report.py tests/test_cli_e2e.py -v` → PASS.
- [ ] **Step 5:** Commit `feat: analysis and reporting activity logging with readable agent logs`.

---

### Task 5: Exports, inventory and completeness

**Files:**
- Create: `src/dfir/activity_export.py`
- Modify: `src/dfir/cli.py` (call exports and inventory in the reporting phase, before `run_finished`)
- Test: `tests/test_activity_export.py`, `tests/test_activity_e2e.py` (extend)

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces:
  - `export_csv(case_dir: Path, out: Path) -> int`. Columns, in order: `seq, run_id, action_id, ts_start, ts_end, duration_s, phase, kind, actor, action, evidence_id, tool, tool_version, status, command, output_path, output_folder, output_file, format, size_bytes, sha256, rows, error, message`. There is one row per output object, or one row with empty output columns. `command` is the argv joined with spaces, quoting items that contain spaces. Text cells use the same formula guard as `timeline.csv` (`_csv_safe` in `report/markdown.py`; import it, don't copy it). Returns the row count.
  - `export_md(case_dir: Path, out: Path) -> None`. One `## <n>. <Phase>` section per phase in phase order, plus `## System`. Each section has a table `| Time (UTC) | Actor | Action | Evidence | Status | Duration | Outputs |`, where Outputs is `path · format` joined with `<br>`. Cells are escaped with the report's `_cell` helper (import it).
  - `zip_phase_logs(case_dir: Path, out: Path) -> None`: zips `logs/` with relative arcnames.
  - `inventory_undeclared(case_dir: Path, logged_paths: set[str]) -> list[OutputFile]`. Lists every file under the case dir not in `logged_paths`, excluding `activity.jsonl`, the `logs/**/phase.log`/`phase.jsonl` files and `*.duckdb.wal`. Format is by extension; each item is marked undeclared.
  - CLI reporting phase, after `write_report`:
    1. Write the three exports with atomic temp+replace, each logged as `artifact_written` (`csv`, `md`, `zip`) with sha256.
    2. Log the five `phase.log`/`phase.jsonl` pairs, all `tools/*.log` and all `agents/*.log` as one `artifact_written` event `action="logs"`.
    3. Run `inventory_undeclared(...)`. If it returns files, write one `artifact_written` event `action="inventory"` with `outputs=[…]` and `details={"undeclared": true}` on the record. The exports are written **before** the inventory, so the zip and CSV are themselves declared. The inventory event is the last record before `run_finished`.

- [ ] **Step 1: Write the failing tests:**

```python
# tests/test_activity_export.py
def test_export_csv_one_row_per_output_and_formula_guard(tmp_path): ...  # a message "=cmd|x" → "'=cmd|x"
def test_export_md_sections_in_phase_order(tmp_path): ...
def test_zip_contains_all_phase_logs(tmp_path): ...
def test_inventory_finds_unlogged_file(tmp_path): ...    # stray file reported; activity.jsonl / phase logs excluded
# tests/test_activity_e2e.py
def test_every_case_file_is_declared(run_cli_fake):
    recs = load_activity(case_dir)
    assert not [r for r in recs if r["action"] == "inventory"], "undeclared files: see inventory record"
    logged = {o["path"] for r in recs for o in r["outputs"]}
    for p in case_dir.rglob("*"):
        if p.is_file() and p.name not in {"activity.jsonl"} and p.name not in {"phase.log", "phase.jsonl"} \
           and not p.name.endswith(".duckdb.wal"):
            assert str(p.resolve()) in logged, f"not in activity log: {p}"
    for name in ["activity_log.csv", "activity_log.md", "phase_logs.zip"]:
        assert (case_dir / "report" / name).exists()
def test_rerun_appends_phase_logs_with_run_header(...)   # second run: 2 run headers in each phase.log, no truncation
```

- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement `activity_export.py` and the CLI wiring. While doing this, make every remaining writer declare its files, so the completeness test passes **without** an inventory record. That covers `state/*.json` (log `artifact_written` with `action="state"` once per run, after the pipeline, listing all state files), `brief.md` (in `case_opened`), `custody.log` (logged in the final `logs` event), `case.duckdb` (Task 3), and the transcripts (Task 4).
- [ ] **Step 4:** Run the full suite `.venv\Scripts\python.exe -m pytest -q` → all PASS.
- [ ] **Step 5: Real smoke run.**
  - Run `& .\.venv\Scripts\dfir.exe run --case logs-smoke "F:\dfir agent\images"`.
  - Check that `cases\logs-smoke\logs\` has 5 phase folders, `report\activity_log.csv`, `.md` and `phase_logs.zip` exist, and no `inventory` record appears.
  - Paste `phase.log` excerpts from ① and ③ into the report.
  - Delete `cases\logs-smoke` afterwards.
- [ ] **Step 6:** Commit `feat: activity log exports, phase log zip and completeness inventory`.

---

## Self-review notes

- **Spec coverage:**
  - §5.1 schema, single writer, outputs with declared format, child-side hashing, completeness test, exports, phase derivation (phase records): Tasks 1–5.
  - §5.1a per-phase folders, `phase.log`/`phase.jsonl`, tool logs, agent logs, phase-specific extra detail, logs registered as outputs, `phase_logs.zip`: Tasks 1, 3, 4, 5.
  - `activity_seq` in custody: Tasks 2 and 3.
  - The console panels in §5.1a (Phase log panel, links) belong to plans B and C.
- **Deferred to plan B:** the orchestrator refactor, run lock, case data service and stop/re-run. Plan A deliberately wires logging into the current `cli.py` flow. Plan B moves that flow into `orchestrator.run_case` unchanged.
- **Type consistency:** `OutputFile`, `describe_file`, `ActivityLog.start/event`, `Action.finish`, `tool_log_path` and `agent_log_path` are defined in Task 1 and used with the same names in Tasks 2–5. The `activity=` keyword is optional everywhere.
