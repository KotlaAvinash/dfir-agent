# Plan B — Console Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A local Python console server (`dfir console`) that serves the built analyst-console bundle and a read-only JSON/SSE API over case folders, honouring the 15-item Plan B contract, plus starting and stopping runs.

**Architecture:** A stdlib `ThreadingHTTPServer` bound to 127.0.0.1 with a token→HttpOnly-cookie handshake. A pure request handler (`api.Api.handle`) routes to small read-only modules:
- an incremental activity-log index;
- pure derivations (phases, steps, agents, trail);
- file readers (manifest, custody, questions, phase logs, safe downloads);
- short-lived read-only DuckDB queries.

Runs are separate `dfir run` processes started through a tiny launcher that adds a stop-file watcher. Busy cases are detected with `CaseLock.holder` (Plan H2) plus the console's own registry.

**Tech Stack:** Python 3.12 stdlib (`http.server`, `threading`, `subprocess`, `secrets`), DuckDB (read-only), typer (CLI), pytest; React/TS/Vite + Vitest for the UI part.

**Spec:** `<repo>\docs\design\2026-12-04-analyst-console-design.md` (§5.1a, §5.2) and the contract `<repo>\docs\plans\2026-12-05-plan-b-console-contract.md` (items 1–15, copied verbatim at the end of this plan).

**Ground truth for shapes:**
- the console side: `console/src/api/types.ts`, `console/mock/api.ts`, `console/mock/server.ts`, `console/mock/fixture-case.ts`;
- the writers: `src/dfir/activity.py`, `src/dfir/cli.py`, `src/dfir/pipeline/runner.py`, `src/dfir/agents/loop.py`, `src/dfir/agents/tools.py`, `src/dfir/verify/deterministic.py`, `src/dfir/custody.py`, `src/dfir/questions.py`.

## Global Constraints

- Work only in the worktree `<worktree>`. Never `cd` to the main checkout.
- **Test commands** (from the worktree):
  - Python: `$env:PYTHONPATH="$PWD\src"; & "<repo>\.venv\Scripts\python.exe" -m pytest -q`. For a single file, append its path.
  - UI: `npx vitest run` in `console/`. Run `npm install` there first if `node_modules` is missing.
- **No new Python dependencies.** The server is stdlib only. `pyproject.toml`, `requirements.lock` and `dfir.deps.PINS` stay unchanged.
- **Do not modify** these paths:
  - `src/dfir/pipeline/`
  - `src/dfir/store/`
  - `src/dfir/intake/`
  - `src/dfir/parsers/`
  - `src/dfir/reverify.py`
  - `src/dfir/case.py`

  In `src/dfir/cli.py`, only ADD the `console` command and the import it needs.
- **The console never writes inside a case folder.**
  - It reads with `Case(Path(dir))`, the bare dataclass.
  - It never calls `Case.at` or `Case.open`, because they `mkdir`.
  - It never constructs `ActivityLog(...)`, because the constructor appends recovery records.
  - Its own files (brief temp files, run console logs, stop/armed control files) live under a runtime dir: `Path(tempfile.gettempdir()) / "dfir-console"`.
- **`CaseLock` exists only on branch `plan-h2-hardening`.** It is `dfir.case.CaseLock`, with a static `holder(case_dir) -> dict | None` that returns `{pid, started_utc, run_id, host}`. Import it guarded: `try: from dfir.case import CaseLock` / `except ImportError: CaseLock = None`. All code and tests must pass both with and without it.
- Edit files with the Edit/Write tools only. Never use shell heredocs, `sed -i` or PowerShell `Set-Content` to write source; they corrupt bytes on this machine.
- Tests use synthetic values only, under `tmp_path`. Never use real evidence, real case folders or `<cases-root>`. Make no real LLM calls.
- **Commits:**
  - Every commit message ends with the line `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
  - Never commit `docs/plans/`, `docs/design/*.md`, `tools/` or case data.
  - Never push or merge.
- **Response format:**
  - Error bodies are always `{"detail": "<string>"}`.
  - Every response carries `Content-Security-Policy: default-src 'self'`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. API responses also carry `Cache-Control: no-store`.
  - JSON is serialised with `json.dumps(obj, ensure_ascii=False, default=str)` and encoded as UTF-8.
  - Activity records are served exactly as parsed from the file (contract 11).
- **Constants:**

| File | Constants |
|---|---|
| `dfir/console/api.py` | `ACTIVITY_DEFAULT_LIMIT=200`, `ACTIVITY_MAX_LIMIT=1000`, `TIMELINE_DEFAULT_PAGE_SIZE=100`, `TIMELINE_MAX_PAGE_SIZE=500`, `TRAIL_PAGE=50`, `MAX_BODY=1_000_000` |
| `dfir/console/server.py` | `SSE_RETRY_MS=1000`, `SSE_POLL_S=0.5`, `SSE_KEEPALIVE_S=15`, `COOKIE="dfir_console"` |
| `dfir/console/caseread.py` | `PHASE_LOG_CHUNK=262144` |
| `dfir/console/runs.py` | `MAX_RUNS=2` |

## Review Focus

1. **A half-written activity line.** A run may be mid-append.
   - The index must never parse or consume a line that lacks its trailing `\n`.
   - Once the line is completed, it must appear exactly once.
   - A file that shrinks (because it was replaced) triggers a full re-read.
   - Tests: `test_partial_line_waits_for_newline` and `test_shrunk_file_reindexes` (Task 1).
2. **The case database is held by a live run.** Opening it with `duckdb.connect(read_only=True)` fails.
   - The findings list falls back to activity-derived findings.
   - Timeline and finding detail answer `503 {"detail": ...}`.
   - Nothing returns 500, and no connection outlives one request.
   - Tests: `test_busy_db_*` (Tasks 4 and 6).
3. **Download path escapes.** All of these must be refused:
   - `..` with either separator;
   - absolute POSIX, Windows, drive-relative and UNC paths;
   - NUL;
   - a symlink pointing outside the case;
   - a directory;
   - anything under `_system/state/secrets/`.

   Tests: `test_safe_case_file_*` (Task 3).
4. **Hostile requests:**
   - a wrong `Host` header (DNS rebinding) → 403;
   - a missing or wrong cookie → 401;
   - a cross-origin POST → 403;
   - a POST whose body is not JSON → 415;
   - a percent-encoded `..` or `/` in a case id → 404, and nothing outside the root is touched.

   Tests: `test_http_*` (Task 7) and `test_unknown_case_and_encoded_traversal` (Task 6).
5. **SSE resume edge cases.** `Last-Event-ID` may be garbage, may be beyond `last_seq`, or may be lower than `after_seq`.
   - Resume from max(valid header, valid query).
   - Never send a record twice.
   - Close cleanly when the client disconnects and when the server shuts down.
   - Tests: `test_sse_*` (Task 7).

---

## File Structure

```
src/dfir/console/__init__.py      package marker (docstring only)
src/dfir/console/index.py         ActivityIndex: incremental tail of logs/activity.jsonl, filters, paging
src/dfir/console/derive.py        pure functions over records: run status, phases, counters, steps, agents, trail
src/dfir/console/caseread.py      read-only case files: discovery, manifest, brief, custody, questions, safe files, phase logs
src/dfir/console/db.py            short-lived read-only DuckDB queries: counts, findings, finding detail, timeline
src/dfir/console/runs.py          RunManager: busy check (CaseLock + registry), spawn, quick-fail detection, stop
src/dfir/console/launch.py        child entry: `python -m dfir.console.launch` (stop-file watcher + dfir cli)
src/dfir/console/api.py           Api.handle(Request) -> Response: routing and every JSON endpoint
src/dfir/console/server.py        HTTP server: auth, headers, static bundle, file streaming, SSE; serve()
src/dfir/cli.py                   + `dfir console` command (add only)
tests/console/__init__.py         (empty)
tests/console/conftest.py         make_case(): synthetic case folder built with the real writers
tests/console/test_index.py, test_derive.py, test_caseread.py, test_db.py, test_runs.py, test_api.py, test_server.py
console/src/...                   Task 8: phase-log panel, log links, evidence statuses; rebuilt bundle in src/dfir/console/static/
```

---

### Task 1: Synthetic case fixture and the activity index

**Files:**
- Create: `src/dfir/console/__init__.py`, `src/dfir/console/index.py`
- Create: `tests/console/__init__.py`, `tests/console/conftest.py`, `tests/console/test_index.py`

**Interfaces:**

**Produces (conftest).** A fixture `case_root(tmp_path) -> Path`, which is the cases root. A helper `make_case(root: Path, name: str = "case-a", *, finished: bool = True, with_db: bool = True) -> Path`, which returns the resolved case dir `root/name`. All values are synthetic. The case is built only with the real writers:

1. **Activity records.** Create `ActivityLog(case_dir, "20261204T100000Z")`. Write these records, in the shapes cli/runner/loop/tools/verifier write:
   - `run_started`.
   - `phase_started` and its finish, for each phase.
   - Identification: `step_finished` `identify` for E001 and E002.
   - Preservation: `step_started` and its finish, `tool:hash` `hash` E001, details `{bytes, sha256, md5, segments}`.
   - Examination, hayabusa step: `step_started` and its finish, `tool:hayabusa`, action `hayabusa`, E001.
     - The finish passes `tool="hayabusa"`, `tool_version="4.5.1"` and `command=[...]`.
     - Its details are `{"rows_loaded": 3, "notes": [], "timeout_s": 3600}`.
     - Its outputs are a `describe_file`d `03_parsed/E001/hayabusa.csv` and the tool log at `activity.tool_log_path("E001", "hayabusa")`. The tool log has format `text` and at least 60 lines of content.
   - Examination: a failed step `tool:dissect` `dissect_windows` E001, with an error.
   - Examination: a reused step, written as a `step_finished` with message "reused from earlier run" and no start.
   - Analysis, agent records:
     - `agent_started` `agent:lead`, details `{model: "fake-model", max_steps: 60}`;
     - two `agent_step` records, details `{step, stop, usage, text}`;
     - one `agent_tool_call` `sql`, details `{arguments: {query: ...}, result_chars, result}`;
     - one failed `agent_tool_call`.
   - Analysis, two `finding_recorded` records:
     - finding 1: details `{finding_id: 1, title, severity: "high", confidence: "high", event_ids: [1, 2], mitre: ["T1003.001"], round: 1}`;
     - finding 2: cites `[3, 999]`.
   - The agent finish. Its outputs include the agent log at `activity.agent_log_path("lead")`; write a few lines to that log first.
   - Reporting: `finding_verified` for finding 1 (`done`, verified) and for finding 2 (`failed`, rejected, `verify_note` "rejected: missing event ids [999]").
   - `run_finished` with status `done`, only when `finished=True`. When `finished=False`, leave the examination phase, one step and the agent open.
2. **Custody.** Use `Custody(case_dir/"01_evidence"/"custody.log")` to record:
   - `.record("hash", tool="dfir-hash", ..., evidence_id="E001", sha256=..., md5=..., activity_seq=<the hash finish seq>)`;
   - one `case_opened` record without `activity_seq`.
3. **Manifest.** `_system/manifest.json` = `{"items": [...]}` with three dict items: E001 `pending`, E002 `listed`, E003 `missing`. Use the `EvidenceItem.to_dict` field names: `evidence_id, path, segments, kind, encrypted, size, mtime_ns, sha256, md5, playbook, status, notes, label, host, os, filesystems, probed`.
4. **Other case files:**
   - `00_brief/brief.md` = "Synthetic brief."
   - `case.json` = `{"layout": 2, "case": name}`
   - `_system/state/questions.json` = two questions in the Plan E shape: one `open`, one `answered`
   - `_system/state/secrets/Q9` = "pw"
5. **Database (only with `with_db`).** Open `dfir.store.schema.open_store(case_dir/"_system"/"case.duckdb")` and insert:
   - events 1–3 (`ts_utc`, `host`, `user`, `artifact`, `event_type`, `message`, `raw_ref`, `source_file`, `evidence_id`). One message contains "lsass".
   - findings 1–2, agent `lead`, with `narrative` text, `mitre`, `event_ids` and `confidence`. Finding 1 has status `verified`. Finding 2 has status `rejected` and `verify_note` "rejected: missing event ids [999]".

   Close the connection.

**Produces (index.py).**
- `class ActivityIndex`:
  - `__init__(self, path: Path)`
  - `refresh(self) -> None`
  - `records(self) -> list[dict]`: a snapshot, ascending seq
  - `last_seq(self) -> int`
  - `runs(self) -> list[str]`: distinct run_ids, newest first, ordered by first appearance
  - `latest_run(self) -> str | None`
  - `after(self, seq: int, limit: int | None = None) -> list[dict]`
  - `page(self, *, after_seq: int = 0, limit: int = 200, phase=None, actor=None, evidence_id=None, kind=None, status=None, run_id=None) -> dict`: returns `{"records", "next_after_seq", "total"}`, with the same semantics as `activityPage` in `console/mock/api.ts`
  - `run_of_seq(self, seq: int) -> str | None`
- `class IndexCache` with `get(self, case_dir: Path) -> ActivityIndex`: one index per resolved case dir, refreshed on each `get`, thread-safe.

- [ ] **Step 1: Write failing tests** in `tests/console/test_index.py`:
  - `test_page_filters_and_total` (on `make_case`):
    - `page(kind="finding_recorded")["total"] == 2`;
    - `page(limit=5)` returns 5 records in ascending seq, and `next_after_seq` equals the 5th seq;
    - following `next_after_seq` until it is null visits every record exactly once;
    - `page(after_seq=last_seq)` gives `{"records": [], "next_after_seq": None, "total": <all>}`.
  - `test_runs_newest_first`: append records from a second `ActivityLog(case_dir, "20261205T000000Z")`. Then `runs() == ["20261205T000000Z", "20261204T100000Z"]` and `latest_run()` is the newer one.
  - `test_partial_line_waits_for_newline`: append the raw bytes of a JSON record without `\n`. After `refresh()` it is absent. Append `\n`. After `refresh()` it is present exactly once.
  - `test_shrunk_file_reindexes`: overwrite activity.jsonl with only its first 3 lines. After `refresh()`, `len(records()) == 3`.
  - `test_garbage_lines_skipped`: the lines `not json`, `[]` and `{"seq": "x"}` are skipped without error.
  - `test_missing_log`: an index on a non-existent path has `records() == []`, `last_seq() == 0` and `runs() == []`.
  - `test_run_of_seq`: returns the record's run_id, or None for an unknown seq.
- [ ] **Step 2: Run** `pytest tests/console/test_index.py -q`. Expected: FAIL (module not found).
- [ ] **Step 3: Implement** `index.py` and write `conftest.py` as specified:
  - Read in binary, from the remembered byte offset to EOF.
  - Consume only through the last `b"\n"`.
  - Decode each line as UTF-8 with `errors="replace"`.
  - Keep a record only when it is a dict with an `int` `seq` (not bool).
  - Keep `records` sorted by seq. Use `bisect.insort` keyed by seq when a record arrives out of order.
  - If the file size is smaller than the offset, reset and re-read.
  - Guard everything with a `threading.Lock`.
- [ ] **Step 4: Run** the test file. Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): activity index and synthetic case fixture (plan B task 1)`.

### Task 2: Derivations: status, phases, counters, steps, agents, trail

**Files:**
- Create: `src/dfir/console/derive.py`, `tests/console/test_derive.py`

**Interfaces:**
- Consumes: record lists from `ActivityIndex.records()`, and `make_case`.
- Produces: pure functions only. `live: bool` means a run of this case is in progress now. `now: datetime | None` exists for testability.

**Run status and phases**
- `run_records(records: list[dict], run_id: str | None) -> list[dict]`
- `run_status(run_recs: list[dict], live: bool, lock_supported: bool) -> str` returns one of `running|done|failed|stopped|idle`:
  - no records → `idle`;
  - live → `running`;
  - otherwise the latest `run_finished` status decides: `done`→`done`, `failed`→`failed`, `interrupted`→`stopped`;
  - with no `run_finished` → `failed` if `lock_supported` (the run died), else `running` (without CaseLock, a live CLI run cannot be told apart).
- `phase_states(run_recs: list[dict], live: bool) -> list[dict]` returns all five `{phase, status, progress, info}` in `PHASE_DIRS` order.
  - Status:
    - no `phase_started` → `not_started`;
    - started, not finished and live → `running`;
    - started, not finished and not live → `interrupted`; also `interrupted` when an `interrupted` record has `action_id` equal to that start's seq;
    - finished → `failed` if the finish status is `failed`, `interrupted` if it is `interrupted`, else `done`.
  - Progress:
    - finished → 100;
    - not started → 0;
    - running → finished steps / started steps of that phase × 100, rounded (0 when there are none).
  - Info:

| Phase | `info` |
|---|---|
| identification | `"{n} items"` (count of identify `step_finished`) |
| preservation | `"{d}/{t} hashed"` |
| examination | `"{d}/{t} steps, {r} running"` |
| analysis | `"{a} agents, {f} findings"` |
| reporting | `"{v} verified, {x} rejected"` |

- `current_phase(phases: list[dict]) -> str | None`: the last phase in order whose status is not `not_started`.
- `run_started_ts(run_recs) -> str | None`: the first record's `ts_start`.
- `elapsed_s(run_recs, live, now=None) -> int | None`: rounded seconds from the first `ts_start`. The end is now when live; otherwise it is the last record's `ts_end or ts_start`.

**Steps** — `steps(run_recs: list[dict], case_dir: Path, live: bool, now=None) -> list[dict]` builds Step dicts per contract item 6 and the `Step` interface in `types.ts`.
- Input: only records with phase `examination` and kind `step_started`, `step_finished` or `interrupted`.
- Identity:
  - Key: `(evidence_id, action)`. The latest start per key wins.
  - A `step_finished` whose `action_id == seq` is a reused step (no start) and is a step by itself.
  - `step_id = f"{evidence_id}-{action}"`, or just `action` when there is no evidence_id.
  - `action_id`: the start's seq, or the finish's own seq for a reused step.
- Values from the finish record:
  - `tool`: the finish `tool` if non-empty, else the actor without `tool:`;
  - `tool_version`: the finish value, or None if it is empty;
  - `command`: the finish command, or `[]`;
  - `rows` = `details.rows_loaded` and `timeout_s` = `details.timeout_s`; each is None if absent or not an int;
  - `outputs`: the finish outputs, or `[]`;
  - `error`: the finish error.
- `status`:
  - the finish status;
  - an open start → `running` when live, else `interrupted`;
  - an `interrupted` record → `interrupted`.
- `elapsed_s`: the finish `duration_s`; for a running step, now − `ts_start`.
- `worker_slot`: the start's `details.worker_slot` if it is an int, else None.
- Logs:
  - `log_path`: the case-relative POSIX path of the first output under `logs/3-examination/tools/`, else None;
  - `log_tail`: the last 50 lines of that file, else None. Read at most the last 65536 bytes, decoded UTF-8 with replace.
- Sorted by `action_id`.

`tools_running(run_recs, live) -> int`: when live, the number of open `step_started` records of any phase in the run; 0 otherwise.

**Agents** — `agents(records: list[dict], case_dir: Path, live_run: str | None) -> list[dict]` returns one Agent per name. The newest run in which the agent has an `agent_started` wins.

| Field | Value |
|---|---|
| `name` | actor without `agent:` |
| `role` | `{"lead": "Lead investigator"}.get(name, f"{name} agent")` |
| `model` | start `details.model` |
| `status` | open start with `run_id == live_run` → `running`; any other open start → `stopped`; finish `done` or `partial` → `done`; finish `failed` → `failed`; finish `interrupted` or an `interrupted` record → `stopped` |
| `run_id` | the run the entry comes from |
| `current_action` | latest non-empty `message` of the agent's records in that run, else `f"{kind}: {action}"` |
| `steps_used` | count of `agent_step` in that run |
| `step_budget` | start `details.max_steps` |
| `log_path` | case-relative path of a finish output under `logs/4-analysis/agents/`; else `logs/4-analysis/agents/{name}-{run_id}.log` if that file exists; else None |

`agents_active(agents: list[dict]) -> int`: the number of agents with status `running`.

**Trail** — `trail(records, name: str, run_id: str, after: int = 0, limit: int = 50) -> dict | None` returns `{"entries", "next_after"}`, or None when the agent has no records in that run.
- Entries per record:
  - `agent_step` → one `thought`. `text` = `details.text` or `message`; `step` = `details.step`.
  - `agent_tool_call` → a `tool_call` followed by a `tool_result`.
    - `tool_call`: `text` = `f"{action}({json.dumps(arguments)})"`, `tool` = action, `args` = arguments.
    - `tool_result`: `text` = `details.result` or `""`; `is_error` = status is `failed`.
  - `finding_recorded` → one `finding`. `text` = the message, or `f"recorded F{finding_id} ({severity}) {title}"`.
- `index` starts at 1. `ts` = `ts_start`. `step` carries the latest agent_step number (0 before any step).

**Findings from the activity log**
- `activity_findings(records: list[dict]) -> list[dict]` returns Finding dicts (the `Finding` shape in `types.ts`) from `finding_recorded` and `finding_verified` records across all runs. The latest record per id wins.

| Field | Value |
|---|---|
| `id` | `f"F{finding_id}"` |
| `agent` | actor without `agent:` |
| `status` | the verify decision, else `draft` |
| `reason` | `verify_note`, only when rejected |
| `summary` | `""` |
| `recorded_ts` | `ts_start` of the latest `finding_recorded` |
| `mitre`, `event_ids`, `confidence` | from the details |

- `recorded_ts_map(records) -> dict[int, str]`: finding_id → `ts_start` of its latest `finding_recorded`.

- [ ] **Step 1: Write failing tests** in `tests/console/test_derive.py`, against `make_case` records read with `ActivityIndex`:
  - `test_phases_finished_case`: all five phases are `done` with progress 100. The examination `info` equals the value computed from the fixture's counts (spell it out in the test).
  - `test_phases_open_run`, on `make_case(finished=False)`:
    - with `live=True`, examination is `running`; with `live=False`, it is `interrupted`;
    - `run_status(..., live=False, lock_supported=True) == "failed"`; with `lock_supported=False` it is `"running"`.
  - `test_run_status_interrupted_is_stopped`: a `run_finished` with status `interrupted` gives `stopped`.
  - `test_steps_shape`:
    - the hayabusa step has `action_id` equal to its start seq, `tool == "hayabusa"`, `tool_version == "4.5.1"`, `rows == 3` and `timeout_s == 3600`;
    - its `log_path == "logs/3-examination/tools/E001-hayabusa-20261204T100000Z.log"`, and its `log_tail` has exactly 50 lines;
    - the failed step has `error` set;
    - the reused step is present with status `done`;
    - the key set equals `{"step_id","action_id","tool","tool_version","action","evidence_id","status","rows","elapsed_s","timeout_s","command","outputs","log_path","log_tail","error","worker_slot"}`.
  - `test_agents_and_trail`:
    - lead has model `fake-model`, `step_budget` 60, `steps_used` 2, status `done`, and a `log_path` under `logs/4-analysis/agents/`;
    - the trail kinds, in record order, are `["thought","thought","tool_call","tool_result","tool_call","tool_result","finding","finding"]` (match the fixture's write order);
    - paging with `limit=3` gives `next_after == 3`;
    - `trail(..., "nobody", ...) is None`.
  - `test_activity_findings`: F1 is `verified`; F2 is `rejected` with `reason` set; the key set matches `Finding`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `derive.py` to the interfaces above.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): derive phases, steps, agents and trail from the activity log (plan B task 2)`.

### Task 3: Read-only case files

**Files:**
- Create: `src/dfir/console/caseread.py`, `tests/console/test_caseread.py`
- Modify: `src/dfir/console/derive.py` (use `case_rel` from here)

**Interfaces:**

**Case discovery**
- `list_case_dirs(root: Path) -> list[Path]`: direct children of `root` that are directories containing `case.json` or `logs/activity.jsonl`, sorted by name. Returns `[]` when root is missing.
- `resolve_case(root: Path, case_id: str) -> Path | None`: validates with `Case.validate_id(root, case_id)` (a ValueError gives None). Returns the dir only when it exists and is listed by `list_case_dirs`.

**Case files**
- `read_manifest_items(case_dir) -> list[dict]`: the `items` list of `_system/manifest.json`, as written. Returns `[]` when the file is missing or corrupt.
- `read_brief(case_dir, limit=100_000) -> str`
- `read_custody(case_dir, run_of_seq: Callable[[int], str | None]) -> list[dict]` returns `CustodyRecord` dicts in file order; bad lines are skipped.

| Field | Value |
|---|---|
| `ts` | `ts_utc` |
| `event` | `action` |
| `evidence_id`, `sha256`, `md5` | passed through |
| `activity_seq` | the int, or None |
| `run_id` | `run_of_seq(activity_seq)` when there is a seq, else None |
| `detail` | the non-empty parts below, joined with `" · "` |

  The `detail` parts, in order:
  - `f"{tool} {tool_version}".strip()`
  - `"args: " + " ".join(args)`
  - `f"status {status}"`
  - `f"step {step}"`
  - `f"match {match}"`
  - `"outputs: " + ", ".join(outputs)`
  - `f"error: {error}"`
- `read_questions(case_dir) -> list[dict]`: `dfir.questions.load_state(Case(case_dir))["questions"]`.
- `open_question_count(questions) -> int`: questions with status `open` and kind other than `summary`.

**Safe downloads**
- `class BadPath(ValueError)`.
- `safe_case_file(case_dir: Path, rel: str) -> Path` returns the resolved path.
  - Raises `BadPath("invalid path")` for:
    - an empty path, a NUL, or a leading `/` or `\`;
    - a drive (`re.match(r"^[A-Za-z]:", rel)`);
    - any `..` component, after splitting on both `/` and `\`;
    - `PureWindowsPath(rel).is_absolute()`;
    - a resolved path outside `case_dir.resolve()`;
    - anything inside `_system/state/secrets` (compared case-insensitively on Windows).
  - Raises `FileNotFoundError` when the target is not a regular file.
- `case_rel(case_dir, abs_path: str) -> str | None`: the POSIX relative path when `abs_path` is under the case dir (compared with `os.path.normcase`), else None. Task 2 has a private equivalent; move it here, and make `derive.py` import it.

**Phase logs** — `PHASE_LOG_CHUNK = 262144`. `phase_log(case_dir, phase: str, offset: int | None) -> dict | None` returns None for a phase not in `PHASE_DIRS`. Otherwise it returns `{"phase", "files": [...], "log": {"path", "size", "offset", "next_offset", "text", "truncated"}}`.
- `files`: entries `{path (case-relative POSIX), name, size_bytes, kind}`, sorted by name.
  - `kind` is one of `phase_log | phase_jsonl | tool_log | agent_log`.
  - Always phase.log and phase.jsonl; for examination also `tools/*.log`; for analysis also `agents/*.log`.
- `log`: phase.log, read from `offset`.
  - When `offset` is None, read from `max(0, size - PHASE_LOG_CHUNK)`. If that start is not 0, skip to just after the first `\n`.
  - An offset greater than size resets to 0.
  - Read at most `PHASE_LOG_CHUNK` bytes and cut at the last `\n`.
  - `next_offset` = offset + the bytes consumed.
  - `truncated` is true when text was skipped before the start (the None-offset case) or the chunk was full (more text follows).
- A missing phase.log gives `size` 0, `text` "" and `files` [].

- [ ] **Step 1: Write failing tests**:
  - `test_list_and_resolve_cases`:
    - `resolve_case(root, "case-a")` is the dir;
    - `"../x"`, `"a/b"`, `"nope"` and `"case-a\x00"` give None;
    - a plain folder without `case.json` or an activity log is not listed.
  - `test_read_manifest_custody_questions`:
    - the custody `hash` record has `run_id == "20261204T100000Z"`, `sha256`/`md5` passed through, and a `detail` containing `"dfir-hash"`;
    - the `case_opened` record has `activity_seq is None` and `run_id is None`;
    - the manifest statuses are `["pending","listed","missing"]`;
    - there are 2 questions, and the open count is 1.
  - `test_safe_case_file_ok`: `"00_brief/brief.md"` and `"00_brief\\brief.md"` resolve; `"07_reports/../00_brief/brief.md"` raises BadPath.
  - `test_safe_case_file_rejects`:
    - each of these raises BadPath: `""`, `"/etc/x"`, `"\\x"`, `"C:x"`, `"C:\\x"`, `"\\\\srv\\share\\x"`, `"a/../../x"`, `"a\x00b"`, `"_system/state/secrets/Q9"`, `"_SYSTEM/State/Secrets/Q9"`;
    - a directory (`"00_brief"`) and a missing file raise FileNotFoundError.
  - `test_safe_case_file_symlink_escape`: create `os.symlink(outside_file, case_dir/"link.txt")` and expect BadPath. Skip on `OSError` (no symlink privilege on Windows).
  - `test_phase_log_tail_and_follow`:
    - the examination `files` include a `tool_log`; the analysis `files` include an `agent_log`;
    - with `offset=None`, `text` ends with `\n` and `next_offset == size`;
    - append a line to phase.log, then call with `offset=next_offset`: `text` is exactly that line;
    - `phase_log(..., "nonsense", None) is None`;
    - with a 300 KB phase.log, the None-offset read has `truncated is True` and does not start mid-line.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `caseread.py`.
- [ ] **Step 4: Run** `tests/console`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): read-only case file readers and safe downloads (plan B task 3)`.

### Task 4: Read-only database queries

**Files:**
- Create: `src/dfir/console/db.py`, `tests/console/test_db.py`

**Interfaces:**
- Consumes: `derive.recorded_ts_map`.
- Produces:

**Connections**
- `class DbBusy(RuntimeError)`.
- A module semaphore `threading.BoundedSemaphore(4)` is held around every connection.
- `connect(case_dir)` is a context manager that yields a DuckDB connection, or None:
  - None when `_system/case.duckdb` is missing;
  - otherwise it opens `duckdb.connect(str(db), read_only=True, config={"enable_external_access": False})` and runs `SET TimeZone='UTC'`;
  - any `duckdb.Error` on connect raises `DbBusy`;
  - it always closes the connection.

**Queries**
- `counts(case_dir) -> tuple[int, int] | None`: (events, findings), or None when there is no DB. `DbBusy` propagates. Cached per case, keyed by the DB file's `(st_mtime_ns, st_size)`.
- `findings(case_dir, records) -> list[dict]`: rows of `findings` ordered by id, in the `Finding` shape. Returns `[]` when there is no DB.

| Field | Value |
|---|---|
| `id` | `f"F{id}"` |
| `summary` | narrative, or `""` |
| `reason` | `verify_note`, only when status is `rejected` |
| `recorded_ts` | from `recorded_ts_map` |
| `mitre`, `event_ids` | lists (empty when NULL) |
| `confidence` | as stored |

- `parse_finding_id(fid: str) -> int | None`: strips exactly one leading `F` or `f`. The rest must be all digits.
- `finding_detail(case_dir, records, fid: str) -> dict | None`: the finding plus `cited_events`, in `event_ids` order.
  - An event that exists: `{event_id, ts_utc, host, user, artifact, event_type, message, raw_ref, source_file, exists: True}`.
  - A missing event: `{"event_id": i, "ts_utc": "", "host": None, "user": None, "artifact": "", "event_type": None, "message": "", "raw_ref": f"missing:{i}", "source_file": None, "exists": False}`.
- `class BadParam(ValueError)`.
- `timeline(case_dir, *, from_=None, to=None, host=None, user=None, artifact=None, q=None, page=1, page_size=100) -> dict` returns `{"rows", "page", "page_size", "total"}`. The caller clamps `page` and `page_size`.
  - `from_` and `to` are parsed with `datetime.fromisoformat(s.replace("Z", "+00:00"))`. A naive value is taken as UTC. A bad value raises `BadParam("invalid from")` or `BadParam("invalid to")`.
  - Filters:
    - `ts_utc >= from_` and `ts_utc <= to`;
    - exact `host`, `user` and `artifact`;
    - `q`: a case-insensitive substring over `message, host, user, artifact, event_type, raw_ref`, using `ILIKE ? ESCAPE '\\'` with `%`, `_` and `\` escaped in q.
  - Order by `ts_utc NULLS LAST, id`.
  - `cited_by` = the ids `F{n}` of the findings whose `event_ids` contain the row id.
  - With no DB: `{"rows": [], "page", "page_size", "total": 0}`.
- **Timestamps:**
  - `ts_utc` is rendered in SQL, under `TimeZone='UTC'`, as `strftime(ts_utc, '%Y-%m-%dT%H:%M:%S.%gZ')` (milliseconds). Check that the format string works on the installed DuckDB, and pick an equivalent if not.
  - NULL becomes `""`.
  - No timezone conversion happens in Python (pytz may be absent).
- Every query is parameterised. User text is never formatted into SQL.

- [ ] **Step 1: Write failing tests**:
  - `test_findings_shape`:
    - F1 is `verified` with `reason is None`; F2 is `rejected` with `reason` set;
    - `summary` equals the narrative;
    - `recorded_ts` equals the `ts_start` of the `finding_recorded` record;
    - the key set equals `{"id","title","severity","status","agent","mitre","event_ids","summary","reason","recorded_ts","confidence"}`.
  - `test_finding_detail_missing_event`:
    - `finding_detail(..., "F2")["cited_events"][1]` is the missing-event dict for 999 (`exists` False, `raw_ref` `"missing:999"`);
    - `"2"` gives the same result;
    - `"FF2"`, `"F"`, `"x"` and `"F99"` give None.
  - `test_timeline_filters`:
    - `q="LSASS"` matches the event whose message contains "lsass" (case-insensitive);
    - `q="%"` matches nothing;
    - `host` filters;
    - `from_` after all events gives total 0;
    - `from_="garbage"` raises BadParam;
    - `page_size=2` returns 2 rows and the total of all rows;
    - the events cited by F1 have `cited_by == ["F1"]`;
    - every `ts_utc` matches `^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$`.
  - `test_no_db`: with `make_case(with_db=False)`, findings is `[]`, the timeline total is 0, `counts is None` and finding_detail is None.
  - `test_busy_db_raises_dbbusy`:
    - In a `subprocess`, open the DB read-write with `duckdb.connect`, print "ready" and sleep.
    - Once "ready" arrives, `findings(...)` must raise `DbBusy`.
    - If the platform still allows the open, skip with a reason.
    - Kill the holder in `finally`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `db.py`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): read-only findings and timeline queries (plan B task 4)`.

### Task 5: Starting and stopping runs

**Files:**
- Create: `src/dfir/console/runs.py`, `src/dfir/console/launch.py`, `tests/console/test_runs.py`

**Interfaces:**

**Produces (runs.py)**
- `RUNTIME_DIR = Path(tempfile.gettempdir()) / "dfir-console"`; `MAX_RUNS = 2`.
- `case_key(case_dir) -> str` = `sha256(os.path.normcase(str(Path(case_dir).resolve())).encode()).hexdigest()[:16]`.
- `control_dir(runtime_dir, case_dir, pid: int) -> Path` = `runtime_dir / f"{case_key(case_dir)}-{pid}"`.
- `lock_supported() -> bool`: CaseLock is importable.
- `lock_holder(case_dir) -> dict | None`: `CaseLock.holder`, or None without CaseLock.
- `class StartError(Exception)` with `status: int` and `detail: str`.
- `class RunManager`:
  - `__init__(self, *, runtime_dir=RUNTIME_DIR, config: Path | None = None, max_runs=MAX_RUNS, python=sys.executable, target: str = "dfir.cli:app", wait_s: float = 3.0, holder=lock_holder)`
  - `live(self, case_dir) -> dict | None`: the holder record, or `{"pid": p.pid, "run_id": None}` for a registry child that is still running (`poll() is None`).
  - `start(self, case_dir: Path, case_id: str, evidence: list[Path], brief: str) -> str | None`: returns the run_id or None; raises StartError(409|400|500).
  - `stop(self, case_dir) -> None`: raises StartError(409).
  - `running_count(self) -> int`

**`start`:**
1. Take a per-case `threading.Lock`. If `live(case_dir)` → `StartError(409, "case is busy: a run is in progress")`.
2. If `running_count() >= max_runs` → `StartError(409, f"{max_runs} runs are already in progress (limit {max_runs})")`.
3. If `brief` is non-empty, write it to `runtime_dir/f"brief-{case_key}-{time_ns}.md"`.
4. Open `runtime_dir/f"run-{case_key}-{time_ns}.log"` to take the child's stdout and stderr.
5. Spawn the child process.
   - Command: `[python, "-m", "dfir.console.launch", "--runtime-dir", str(runtime_dir), "--case-dir", str(case_dir), "--target", target, "--", "run", *map(str, evidence), "--case-dir", str(case_dir), "--case", case_id, *(["--brief", brief_file] if brief else []), *(["--config", str(config)] if config else [])]`.
   - Use `stdin=DEVNULL` and `cwd=runtime_dir`.
   - On Windows use `creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW`, so closing the console never stops the run. On POSIX use `start_new_session=True`.
   - The child inherits the environment, including `PYTHONPATH`, so tests and dev checkouts work.
6. Register the Popen.
7. Poll for up to `wait_s` seconds:
   - **The child exits.** Read the last 2000 characters of its log.
     - Status: 409 if the text contains `"being processed"` or `"busy"`; else 400 if the exit code is 2; else 500.
     - `detail` is the last non-empty log line, or `f"run exited with code {rc}"`.
   - **`holder(case_dir)` shows the child's pid.** Return the holder's `run_id`.
   - **The child is still alive when `wait_s` ends.** Return None.

**`stop`:**
1. `rec = live(case_dir)`. If there is none → `StartError(409, "no run in progress")`.
2. `d = control_dir(runtime_dir, case_dir, rec["pid"])`.
3. If `d/"armed"` is missing → `StartError(409, "this run was not started from the console; stop it where it was started (Ctrl+C)")`.
4. Otherwise write an empty `d/"stop"` and return.

**Produces (launch.py)** — `main(argv: list[str] | None = None) -> int`, with `if __name__ == "__main__": sys.exit(main())`.
1. Parse `--runtime-dir`, `--case-dir` and `--target` (`module:attr`); everything after `--` is passed on.
2. Compute `d = control_dir(runtime_dir, case_dir, os.getpid())`, create it, and write `d/"armed"` containing the pid.
3. Start a daemon thread that polls `d/"stop"` every 0.25 s.
   - The first time it sees the file, it calls `_thread.interrupt_main()`.
   - While the main thread is still running, it calls it again every 30 s.
4. Resolve the target and run it, catching `SystemExit` to get the exit code.
   - A click/typer object (it has `main`) is called as `target(args=rest, prog_name="dfir", standalone_mode=True)`.
   - Anything else is called as `target(rest)`.
5. In `finally`, remove `d` and its files (`shutil.rmtree(..., ignore_errors=True)`).
6. Return the exit code; return 130 on KeyboardInterrupt.

- [ ] **Step 1: Write failing tests** with a fake target.
  - **The fake target.** The test writes a module `fakerun.py` into `tmp_path/"mods"`. Monkeypatch `os.environ["PYTHONPATH"]` to `mods + os.pathsep + <worktree src>` so the child finds it. `fakerun.app(argv)` behaves as follows:
    - It writes `argv` to the file named by env `FAKE_OUT`.
    - If env `FAKE_MODE=fail`, it prints `"error: evidence path not found"` to stderr and calls `sys.exit(2)`.
    - If env `FAKE_MODE=busy`, it prints `"error: case is being processed by PID 1"` to stderr and calls `sys.exit(2)`.
    - Otherwise, for `argv[0] == "run"`, it loops (sleeping 0.05 s) until interrupted. On `KeyboardInterrupt` it writes "stopped" to `FAKE_OUT + ".stop"` and returns 130.
  - **Tests.** Every test kills leftover children in a fixture finalizer.
    - `test_start_spawns_and_stop_interrupts`:
      - `start` returns None (the fake takes no CaseLock);
      - `live(case_dir)` is set;
      - the argv file lists `run`, the evidence, `--case-dir`, `--case` and `--brief`;
      - after `stop`, the child writes `.stop` within 10 s and exits with 130;
      - afterwards `live` is None and the control dir is gone.
    - `test_second_start_is_409`: while the first run is alive, starting again raises StartError 409.
    - `test_max_runs`: with `max_runs=1`, starting a second case raises 409.
    - `test_quick_failure_maps_status`: `FAKE_MODE=fail` raises StartError 400 with a detail containing "evidence path not found"; `FAKE_MODE=busy` raises 409.
    - `test_stop_without_run_409`: no run → 409.
    - `test_stop_foreign_run_409`: `holder=lambda d: {"pid": os.getpid(), "run_id": "x"}` and no armed file → 409, with a detail containing "not started from the console".
    - `test_holder_busy_409`: `holder=lambda d: {"pid": 1, "run_id": "r"}` → start raises 409 without spawning.
    - `test_lock_holder_without_caselock`: with `runs.CaseLock` monkeypatched to None, `lock_holder(tmp) is None` and `lock_supported() is False`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `runs.py` and `launch.py`.
- [ ] **Step 4: Run** it twice, to catch flakiness. Expected: PASS both times.
- [ ] **Step 5: Commit** `feat(console): start runs through a stop-aware launcher, CaseLock busy check (plan B task 5)`.

### Task 6: The API handler

**Files:**
- Create: `src/dfir/console/api.py`, `tests/console/test_api.py`

**Interfaces:**
- Consumes: Tasks 1–5.
- Produces:
  - `@dataclass Request(method: str, path: str, query: dict[str, str], headers: dict[str, str], body: bytes = b"")`
    - `path` is already split from the query and is still percent-encoded.
    - `query` holds the first value of each key.
    - Header names are lower-case.
  - `@dataclass Response(status: int, body: object = None, headers: dict[str, str] = field(default_factory=dict), file: Path | None = None)`
    - `body` is a JSON-able object, or `bytes`/`str`.
    - When `file` is set, the server streams that file.
  - `class Api`:
    - `__init__(self, root: Path, runs: RunManager, cache: IndexCache | None = None)`
    - `handle(self, req: Request) -> Response | None`: None means the path is not an API path, and the server serves static files instead.
    - `stream_case(self, case_id: str) -> tuple[Path, ActivityIndex] | None`: the server's hook for SSE. `handle` does not serve the SSE route.
    - `detail(self, case_dir, case_id) -> dict`: builds CaseDetail (contract 3).
  - **CaseDetail fields:**
    - from `CaseSummary`: `id, status, phase, started, evidence_count, finding_count, event_count`;
    - plus `run_id` (the latest run), `runs`, `has_activity_log`, `elapsed_s`, `brief`, `phases`, `agents_active`, `tools_running`, `last_seq`, `open_questions`, `case_dir`;
    - `case_dir` = `str(case_dir.resolve())`;
    - `live` = `runs.live(case_dir) is not None`;
    - `finding_count` and `event_count` come from `db.counts`. When that raises `DbBusy` or returns None, fall back to `len(activity_findings)` and to the sum of `rows_loaded` over the latest run's examination finish records.

**Routes.** Split the path on `/`, then decode each segment with `urllib.parse.unquote`; malformed percent-encoding → 400. An unknown case id gives 404 `"case not found"` on every route.

| Method and path | Behaviour |
|---|---|
| `GET /api/cases` | list of `CaseSummary` |
| `POST /api/cases` | create a case, or resume one (rules below) |
| `GET /api/cases/{id}` | CaseDetail |
| `GET .../activity` | `index.page(...)`. Parse `after_seq` and `limit` like the mock's `intParam`: a bad value gives the default; limit is clamped to 1..1000; after_seq ≥ 0 |
| `GET .../evidence` | manifest items |
| `GET .../steps` | `derive.steps` for the latest run |
| `GET .../agents` | `derive.agents` |
| `GET .../agents/{name}/trail?after=&run_id=` | trail. `run_id` defaults to that agent's run in `derive.agents`. None → 404 `"agent not found"` |
| `GET .../findings` | `db.findings`; on DbBusy, `derive.activity_findings` |
| `GET .../findings/{fid}` | `db.finding_detail`. None → 404 `"finding not found"`. DbBusy → 503 `"the case database is in use by the running case; try again when the run finishes"`. No DB → the activity-derived finding with `cited_events: []`, else 404 |
| `GET .../timeline` | clamp page ≥ 1 and page_size to 1..500 (default 100), like the mock, and echo both. BadParam → 400. DbBusy → 503 (same detail as above) |
| `GET .../custody` | `read_custody` |
| `GET .../questions` | `read_questions` |
| `GET .../files?path=` | file download (rules below) |
| `GET .../phase-logs/{phase}?offset=` | `caseread.phase_log`. Unknown phase → 404 `"phase not found"`. A bad offset is treated as None |
| `POST .../stop` | `runs.stop` → 200 `{"ok": true}`. StartError → its status and detail |
| any other `/api/...` | 404 `"unknown endpoint"` |
| a known route with the wrong method | 405 `"method not allowed"` |

**`POST /api/cases` rules:**
- The body must be JSON of at most MAX_BODY bytes: `{case: str, evidence_paths: [str, ...] non-empty, brief: str, resume?: bool}`.
- Validation errors → 400, with the mock's detail strings: `"invalid case id"`, `"evidence_paths must be a non-empty list of paths"`, `"brief must be text"`.
- The case id is checked with `Case.validate_id(root, case)`.
- A missing evidence path → 400 `f"evidence path not found: {p}"`.
- An existing case folder without `resume: true` → 409 `"case already exists"`.
- Otherwise call `runs.start(...)` and return 201 `{"id": case, "run_id": run_id}`. A StartError maps to its own status.

**`GET .../files?path=` rules:**
- Use `safe_case_file`. BadPath → 400 `"invalid path"`. FileNotFoundError → 404 `"file not found"`.
- On success return `Response(200, file=p, headers={"Content-Type": "application/octet-stream", "Content-Disposition": ...})`.
- The Content-Disposition value is `attachment; filename="<name with [^\w.-] → _>"; filename*=UTF-8''<percent-encoded name>`.

- [ ] **Step 1: Write failing tests** with `Api(case_root, RunManager(holder=lambda d: None, runtime_dir=tmp_path/"rt"))` and `make_case`:
  - `test_contract_shapes`: assert exact key sets against `console/src/api/types.ts`:
    - CaseSummary;
    - CaseDetail: its keys ⊇ the contract-3 keys, including `runs`, `phases`, `case_dir`, `last_seq` and `open_questions`;
    - Step, Agent, TrailPage, Finding, FindingDetail, and the `cited_events` entries;
    - TimelinePage and TimelineRow, including `cited_by` and `source_file`;
    - CustodyRecord and ActivityPage.
  - `test_detail_values`:
    - `status == "done"`, `phase == "reporting"`, `runs == [run_id]`;
    - `last_seq` equals the index's last seq;
    - `open_questions == 1`, `evidence_count == 3`, `finding_count == 2`, `event_count == 3`;
    - `case_dir == str(case_dir.resolve())`, and `Path(output["path"]).is_relative_to(Path(detail["case_dir"]))` for the hayabusa output;
    - `has_activity_log` is True.
  - `test_legacy_case`: a folder with only `case.json` gives:
    - `status "idle"`, `has_activity_log` False, all phases `not_started`, `last_seq` 0 and `runs` [];
    - every list endpoint returns `[]` or an empty page, never a 500.
  - `test_activity_paging_contract`:
    - the default limit is 200;
    - `limit=5000` is clamped to 1000, and `limit=abc` gives the default;
    - `status=failed` and `run_id` filter;
    - `total` counts all matches.
  - `test_findings_ids`: `/findings/F1` and `/findings/1` match; `/findings/FF1` → 404; timeline `cited_by` uses `"F1"`.
  - `test_timeline_contract`: `page_size=9999` is clamped to 500 and echoed; `from=nope` → 400 with `{"detail": str}`.
  - `test_files`:
    - `path=00_brief/brief.md` → 200 with `file` set and a Content-Disposition starting `attachment;`;
    - `path=../x`, `path=C:\\x`, an absolute path and the secrets path → 400;
    - a missing file → 404.
  - `test_unknown_case_and_encoded_traversal`: `/api/cases/%2E%2E/activity` and `/api/cases/..%2Fcase-a` → 404; `/api/cases/%ZZ` → 400.
  - `test_create_case`:
    - a missing body or bad JSON → 400;
    - a bad id `"a/b"` → 400;
    - a missing evidence path → 400;
    - an existing case → 409; with `resume: true`, `runs.start` is called;
    - a new id with a fake `RunManager` subclass whose `start` returns `"R1"` → 201 `{"id": ..., "run_id": "R1"}`;
    - a StartError(409) → 409.
  - `test_stop`: with no live run → 409; with a fake manager → 200 `{"ok": True}`.
  - `test_busy_db_fallbacks`: monkeypatch `db.counts`, `db.findings`, `db.finding_detail` and `db.timeline` to raise `DbBusy`. Then:
    - detail still returns 200, with activity-derived counts;
    - findings returns the 2 activity-derived findings;
    - finding detail and timeline return 503 with a string `detail`.
  - `test_phase_logs_route`: the examination route lists the tool log; an unknown phase → 404.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `api.py`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(console): JSON API for every console endpoint (plan B task 6)`.

### Task 7: HTTP server, auth, static bundle, SSE and `dfir console`

**Files:**
- Create: `src/dfir/console/server.py`, `tests/console/test_server.py`
- Modify: `src/dfir/cli.py` (add the `console` command only)

**Interfaces:**
- Consumes: `Api`, `Request`, `Response`, `RunManager`.
- Produces:

**`class ConsoleServer`**
- `__init__(self, root: Path, *, port: int = 0, token: str | None = None, runs: RunManager | None = None, static_dir: Path | None = None)`
  - It binds `("127.0.0.1", port)` only; there is no host parameter.
  - `token` defaults to `secrets.token_urlsafe(32)`.
  - `static_dir` defaults to `Path(dfir.console.__file__).parent / "static"`.
- Properties `port` and `url`, where `url` = `f"http://127.0.0.1:{port}/?token={token}"`.
- Methods `serve_forever()`, `start_in_thread() -> threading.Thread` and `shutdown()`.
- It uses `ThreadingHTTPServer` with `daemon_threads = True`. `shutdown` sets a stop event that SSE loops check.

**Request handling, in this order:**
1. **Host check.** The `Host` header must be `127.0.0.1:{port}` or `localhost:{port}`. Otherwise → 403 `{"detail": "forbidden host"}`.
2. **Token handshake.** If the query has `token` equal to the server token (compared with `hmac.compare_digest`):
   - answer 303, redirecting to the same path with the `token` parameter removed and other parameters kept;
   - set `Set-Cookie: dfir_console=<token>; HttpOnly; SameSite=Strict; Path=/`.

   A wrong token is treated as no authentication.
3. **Auth.** The `dfir_console` cookie must match. Otherwise:
   - `/api/*` → 401 `{"detail": "unauthorized"}`;
   - other paths → 401 `text/plain`: "Open the console with the URL printed by `dfir console`."
4. **POST checks:**
   - An `Origin` header, when present, must be `http://127.0.0.1:{port}` or `http://localhost:{port}`; otherwise → 403.
   - `Content-Type` must start with `application/json`; otherwise → 415 `{"detail": "expected application/json"}`.
   - Read at most `MAX_BODY` bytes per Content-Length. A larger body → 413.
5. **SSE** (`GET /api/cases/{id}/stream`):
   - Look the case up with `api.stream_case(id)`; None → 404.
   - Headers: `text/event-stream; charset=utf-8`, `Cache-Control: no-cache`, plus the security headers.
   - First write `retry: 1000\n\n`.
   - `after` = the larger of the `Last-Event-ID` header and the `after_seq` query parameter. A value that does not parse as an int, or is negative, counts as 0.
   - Then loop until the client disconnects or the server shuts down:
     1. `index.refresh()`;
     2. for each record in `index.after(after)`, write `id: {seq}\ndata: {json}\n\n` and set `after = seq`;
     3. flush, and write `: keep-alive\n\n` whenever `SSE_KEEPALIVE_S` seconds pass without data;
     4. wait `SSE_POLL_S` on the stop event.
   - `BrokenPipeError`, `ConnectionResetError` and `ConnectionAbortedError` end the loop quietly.
6. **Other API requests** go to `api.handle(...)`:
   - A JSON body is sent as `application/json; charset=utf-8` with `Cache-Control: no-store`.
   - A `file` response is streamed in 64 KiB chunks, with `Content-Length`.
   - A file that cannot be opened (`PermissionError` or `OSError`, for example locked by the run) → 409 `{"detail": "file is in use: ..."}`.
7. **Static files:**
   - `GET /` → `index.html`.
   - `GET /<rel>` → the file under `static_dir`, with the same `..`/absolute guard. A path outside `static_dir`, or a missing file → 404.
   - Content-Type comes from this fixed map:

| Extension | Content-Type |
|---|---|
| `.html` | `text/html; charset=utf-8` |
| `.js` | `text/javascript; charset=utf-8` |
| `.css` | `text/css; charset=utf-8` |
| `.svg` | `image/svg+xml` |
| `.png` | `image/png` |
| `.ico` | `image/x-icon` |
| `.woff2` | `font/woff2` |
| `.json` | `application/json` |
| anything else | `application/octet-stream` |

8. **Every response** carries the security headers from Global Constraints. `log_message` is silenced, so there is no stderr access log.

**`serve(root: Path, *, port: int = 0, open_browser: bool = True, config: Path | None = None) -> None`:**
- builds the server with `RunManager(config=config)`;
- prints `url` to stdout and, when asked, opens it with `webbrowser.open`;
- serves until `KeyboardInterrupt`.

**CLI (`src/dfir/cli.py`):**
- `@app.command("console")` with `def console(cases_dir: Optional[Path] = typer.Option(None, "--cases-dir", ...), port: int = typer.Option(0, "--port", ...), no_browser: bool = typer.Option(False, "--no-browser", ...), config: Optional[Path] = typer.Option(None, "--config", ...))`.
- `config` defaults to `dfir.doctor.default_config_dir()`.
- The root is `cases_dir`, else `default_cases_root(load_settings(config / "settings.yaml"))`.
- Import lazily with `from dfir.console.server import serve`, then call `serve(root.resolve(), port=port, open_browser=not no_browser, config=config)`.
- Docstring: "Open the analyst console (local web UI, 127.0.0.1 only)."

- [ ] **Step 1: Write failing tests.**
  - **Setup:**
    - Run `ConsoleServer(case_root, runs=RunManager(holder=lambda d: None, runtime_dir=tmp_path/"rt"))` in a thread.
    - Give it a `static_dir` written by the test, containing `index.html` and `assets/a.js`.
    - Use `http.client`, so the Host and Cookie headers can be set.
  - **Auth and request rules:**
    - `test_http_token_handshake`:
      - `GET /?token=<t>&x=1` → 303 with `Location` `/?x=1`, and a `Set-Cookie` containing `HttpOnly` and `SameSite=Strict`;
      - `GET /` without the cookie → 401;
      - `GET /` with the cookie → 200 index.html, with `Content-Security-Policy: default-src 'self'` and `X-Content-Type-Options: nosniff`.
    - `test_http_wrong_token_and_no_cookie_api_401`: the 401 body is JSON `{"detail": "unauthorized"}`.
    - `test_http_bad_host_403`: `Host: evil.example:{port}` → 403, even with the cookie.
    - `test_http_post_rules`:
      - a POST with `Origin: http://evil` → 403;
      - a POST with `text/plain` → 415;
      - `POST /api/cases/case-a/stop` as JSON, with no run going → 409.
  - **Static files and downloads:**
    - `test_http_static`: `/assets/a.js` → `text/javascript`; `/assets/../../x` → 404; `/nope.js` → 404.
    - `test_http_file_download`: `/api/cases/case-a/files?path=00_brief/brief.md` → 200; the body equals the file bytes, and Content-Disposition is an attachment.
    - `test_http_bundle_is_csp_safe`: `src/dfir/console/static/index.html` has no inline `<script>` without `src` and no `http:`/`https:` URLs, and every asset it references exists.
  - **SSE:**
    - `test_sse_stream_and_resume`:
      1. Open the stream with the cookie and read lines with a socket timeout. The first event block is `retry: 1000`.
      2. The next events carry `id:` equal to seqs 1..N, in order, and each `data` parses to its record.
      3. Reconnect with `Last-Event-ID: 3` and `?after_seq=1`: the first id is 4.
      4. Reconnect with `Last-Event-ID: garbage` and `after_seq=2`: the first id is 3.
      5. While connected, append a record with an `ActivityLog` built on the test side (the test may write; the server may not). It arrives within 3 s, exactly once.
    - `test_sse_unknown_case_404`, and `test_sse_requires_cookie` (401).
    - `test_shutdown_closes_streams`: with a stream open, `shutdown()` returns within 5 s.
  - **CLI:** `test_cli_console_registered`: `typer.testing.CliRunner().invoke(app, ["console", "--help"])` exits 0, and the output mentions `--cases-dir`, `--port` and `--no-browser`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `server.py` and the CLI command.
- [ ] **Step 4: Run** `tests/console`, then the full suite. Expected: PASS.
- [ ] **Step 5: Smoke check.** Start `python -m dfir.cli console --cases-dir <tmp case root> --no-browser` in the background. Check the cookie flow and `/api/cases` with `curl`, then stop it. If that is impractical, say so in the report.
- [ ] **Step 6: Commit** `feat(console): HTTP server with cookie auth, SSE and the dfir console command (plan B task 7)`.

### Task 8: UI — phase-log panels, log links, evidence status values (contract 14, 15)

**Files:**
- Modify: `console/src/api/types.ts`, `console/src/api/client.ts`, `console/mock/api.ts`, `console/mock/fixture-case.ts` (for phase-log mock data, if needed), `console/src/views/phases/common.tsx`, `console/src/views/phases/Identification.tsx`, `console/src/views/phases/Examination.tsx`, `console/src/views/phases/Analysis.tsx`, the other phase screens (to mount the panel), `console/src/views/Agents.tsx` (if it shows agent cards)
- Create: `console/src/views/phases/PhaseLog.tsx`, `console/src/views/phases/PhaseLog.test.tsx`
- Rebuild: `src/dfir/console/static/` (with `npm run build`)

**Interfaces:**
- Consumes:
  - `GET /api/cases/{id}/phase-logs/{phase}?offset=`, which returns a `PhaseLogResponse` (the shape of `phase_log` in Task 3);
  - `fileUrl(id, path)`.
- Produces:

**Types (`types.ts`):**
- `export type EvidenceStatus = "pending" | "unsupported" | "encrypted" | "attached" | "merged" | "listed" | "unpacked" | "missing";`
- `export interface PhaseLogFile { path: string; name: string; size_bytes: number; kind: "phase_log" | "phase_jsonl" | "tool_log" | "agent_log" }`
- `export interface PhaseLogChunk { path: string; size: number; offset: number; next_offset: number; text: string; truncated: boolean }`
- `export interface PhaseLogResponse { phase: PhaseName; files: PhaseLogFile[]; log: PhaseLogChunk }`

**Client:** `getPhaseLog(id: string, phase: PhaseName, offset?: number) => request<PhaseLogResponse>(...)`.

**Mock:**
- `handleApi` serves `phase-logs/{phase}` from the fixture: a synthetic phase.log text built from the fixture's records for that phase, in the `phase.log` block format.
- An unknown phase gives 404.
- Keep `mock.test.ts` passing, and add a case for the new route.

**`PhaseLog({ phase }: { phase: PhaseName })` panel.** It is mounted at the bottom of each of the five phase screens, under an `<h3>Phase log</h3>`.
- Loading:
  - It loads the tail first (no offset).
  - While `detail.status === "running"`, it polls every 2000 ms with `offset = next_offset` and appends the text.
  - It keeps at most the last 2000 lines.
- Blocks: the text is split into blocks. A new block starts at each line that begins with `[` or `=====`.
- Filters:
  - A level `<select>`: `All` or `Problems`. Problems are blocks whose header ends with `· failed`, `· partial`, `· interrupted` or `· skipped`, or that contain a line starting with `    error:`.
  - An evidence `<select>`: `All` plus the distinct evidence ids parsed from the block headers. The evidence id is the 4th `·`-separated field; `-` means none.
- Rendering:
  - The text renders in a `<pre>` as plain text. `dangerouslySetInnerHTML` is never used.
  - Each entry of `files` gets a download link: `<a href={fileUrl(caseId, f.path)} download>`.
  - Errors are shown with the existing error-hint pattern.

**Log links:**
- Examination `StepBody`: when `step.log_path` is set, the "Tool log" row becomes a download link to `fileUrl(caseId, step.log_path)`.
- Analysis agent cards and `TrailBody` (and `Agents.tsx`, if it lists agents): when `agent.log_path` is set, show an "Agent log" download link.

**Evidence status values:**
- Pill classes: `missing` → `warn`; `listed`, `unpacked`, `attached` and `merged` → neutral (`q`).
- `reasonOf` treats `missing` the same as encrypted and unsupported.
- Any limitation or warning counts in Identification count only `unsupported`, `encrypted` and `missing`.

- [ ] **Step 1: Write failing tests.** Run `npm install` in `console/` first if `node_modules` is missing. Write the new tests in `PhaseLog.test.tsx`, and extend the existing phase and evidence tests. Mock `fetch` the way the existing tests do.
  - `renders phase log text inert`: log text containing `<script>alert(1)</script>` and `[link](javascript:x)` appears as literal text; no script or anchor element is created from it.
  - `problems filter keeps failed blocks only`: with two blocks, one `· done` and one `· failed`.
  - `evidence filter`.
  - `lists download links for every file`: each href equals `fileUrl(caseId, path)`.
  - `polls while running and appends with next_offset`: with fake timers, the second fetch URL has `offset=<next_offset>`.
  - `tool log link in step drawer`.
  - `agent log link`.
  - `listed and unpacked are neutral, missing warns`: the pill classes are `q`, `q` and `warn`.
- [ ] **Step 2: Run** `npx vitest run`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npx vitest run`, `npx tsc --noEmit -p tsconfig.app.json` and `npm run lint`. Expected: all pass.
- [ ] **Step 5: Run** `npm run build`, which replaces `src/dfir/console/static/`. Then run `pytest tests/console/test_server.py -q`; the bundle CSP test must still pass.
- [ ] **Step 6: Commit** the UI sources and the rebuilt `src/dfir/console/static/`, with message `feat(console): phase-log panels, log links and evidence status values (plan B task 8)`.

### Task 9: Full verification (controller)

- [ ] Run the full Python suite and `npx vitest run`. Both must pass; record the counts.
- [ ] Run `git status`. It must be clean, and nothing from `docs/plans`, case data or `node_modules` may be staged.
- [ ] Walk through contract items 1–15 and name the test that proves each one, for the final report.

---

## Contract items (verbatim from `2026-12-05-plan-b-console-contract.md`)

1. **Activity** `GET /api/cases/{id}/activity?after_seq&phase&actor&evidence_id&kind&status&run_id&limit` (default 200, max 1000) → `{records (ascending seq), next_after_seq|null, total}` (total = all matches).
2. **Stream** SSE `id: <seq>` + `data: <record JSON>`; resume from max(Last-Event-ID header, after_seq query); send `retry:` and keep-alives; cookie auth works for EventSource.
3. **CaseDetail**: id, status (running|done|failed|stopped|idle), phase, started, counts, run_id, has_activity_log, elapsed_s, brief, last_seq, open_questions, **runs** (all run ids newest first), **phases** (all five in order), agents_active, tools_running (latest run), **case_dir** (absolute, same Path.resolve() as activity output paths).
4. **Files** `GET /api/cases/{id}/files?path=` — CASE-RELATIVE only; reject absolute, `..`, NUL; Content-Disposition attachment; must be fetch()-readable with the cookie (report preview reads report.md).
5. **Findings**: ids are strings normalising to the int DB id by stripping one leading `F` ("F7"); `/findings/{fid}` accepts the same; timeline `cited_by` uses it; `summary` = narrative; `reason` = verify_note (only when rejected); `recorded_ts` from the finding_recorded record; `cited_events[].exists` false for missing ids.
6. **Steps**: action_id = seq of latest run's step_started; tool/tool_version/command from the finish record; rows = details.rows_loaded; timeout_s = details.timeout_s; plus log_tail, log_path, error, worker_slot (record details.worker_slot on start records).
7. **Agents**: step_budget = details.max_steps; run_id; current_action; log_path. Trail `?after=` → `{entries, next_after}`.
8. **Custody**: ts_utc→ts, action→event, a detail string, pass sha256/md5/evidence_id/activity_seq, add run_id via activity_seq.
9. **Questions** `GET /api/cases/{id}/questions` → Plan E state shape; `dfir answer --case-dir <dir> <QID> <value>` syntax must match the real CLI.
10. **Timeline**: page_size clamped to 500 and echoed; bad from/to → 400.
11. **Records** served as written (console now tolerates "" for message/tool), md5 on outputs once Plan E Task 10 lands.
12. **Errors** `{detail: string}`; create case 201 `{id, run_id}`; stop `{ok}` or 409.
13. **Static**: bundle uses relative asset URLs (base "./"); serve index.html at `/`, `assets/` beside it; CSP default-src 'self' works (no inline scripts, no external URLs).
14. Open from design §5.1a: phase-log panels and links from tool rows / agent cards to their logs — add to Plan B (UI + endpoint).
15. **Evidence status values** (Plan E fix wave): `EvidenceItem.status` ∈ pending | unsupported | encrypted | attached | merged | **listed** (text documents and unparsed archive children; not a limitation) | **unpacked** (archive unpacked fine; not a limitation) | **missing** (Plan H2). The console's evidence table/badges must render listed/unpacked as neutral states and only unsupported/encrypted/missing as warnings.

## Known gaps (to report, not to fix here)

- `worker_slot`: the runner (`src/dfir/pipeline/runner.py`, which this branch may not modify) does not yet write `details.worker_slot` on step_started records, so `worker_slot` stays null until it does.
- The design's per-run case data service and DB proxy (§5.2) require the orchestrator refactor in pipeline code this branch may not touch. Until it exists, the console reads `case.duckdb` read-only only when no run holds it, and answers 503 (timeline and finding detail) or falls back to the activity log (findings and counts) while a run writes it.
- Stop works for runs started from the console (launcher stop-file → KeyboardInterrupt in the run). A CLI-started run answers 409, and the stop is recorded by the run's own `run_finished` `interrupted` record, not by the console (the console never writes the activity log).
- `CaseLock` lands with Plan H2. Before the merge, busy detection covers only runs started by this console, and a run without `run_finished` reads as `running`.
