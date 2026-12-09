# Analyst Console and Activity Log — Design

Date: 2026-12-04
Status: Draft for approval
Builds on: `2026-12-04-dfir-agent-design.md` (the DFIR agent). Milestone 1 of that design is complete and is the base for this work.

## 1. Intent

The main analyst needs to **see everything the autonomous system is doing**, live and afterwards:
- which phase the case is in;
- what each phase is doing;
- how many agents are working, and what each is doing;
- which tool is running;
- what was produced.

The analyst then needs to **dig into the results like a forensic tool**. The user wants this to feel like a proper application, not a rushed dashboard.

The second requirement is **complete traceability**. The tool must keep a log of everything it did:
- timestamps;
- which tool or agent did it, with the exact command;
- what went in;
- where every output was saved: folder, file, full path and format.

The console is built on that log, so the two are designed together.

## 2. Goals, non-goals, anti-goals

**Goals**
- **Activity log.** One append-only activity log per case records every action, with start and end time, phase, actor, tool and version, command, inputs, and outputs (full path, folder, file name, format, size, SHA-256, row count), plus status and errors. It is exported at the end of each run as CSV and Markdown.
- **Five phases.** The processing is presented as five forensic phases: ① Identification → ② Preservation → ③ Examination → ④ Analysis → ⑤ Reporting. Each phase has its own screen, opened in its own closable tab by clicking the phase.
- **Live overview** of everything at once: current phase(s), worker slots, active agents, live agent feed, latest findings.
- **Forensic workspace views**, cross-linked: Evidence, Timeline, Findings, Agents, Custody and Activity Log. Clicking a finding shows the exact evidence rows it cites. Clicking a tool run shows its command line, version, log and output files. Clicking an agent shows its reasoning trail and tool calls.
- **A desktop application** that opens with `dfir gui` in its own native window, and the same UI reachable in a browser for remote watching (`dfir gui --browser`).
- A **New case** form (evidence paths, brief, case name) so the analyst can start a run without the terminal.
- **Replay.** Finished cases open with the full history.

**Non-goals (this design)**
- Editing evidence, findings or results from the UI. Steering agents mid-run (pause, re-task, approve or reject findings). These could come later.
- Multi-user accounts and authentication beyond a local access token.
- A single-file `.exe` installer. That is a later packaging step.
- Specialist, correlation and LLM-verifier agents. These arrive with milestone 2, and the UI shows whatever agents exist.

**Anti-goals**
- The console changing or locking evidence, or slowing the pipeline noticeably.
- Any action of the system that is missing from the activity log, or an output file whose path or format can't be found from the log.
- Evidence-derived or LLM-derived text rendered as HTML (an XSS route from attacker-controlled evidence).
- A UI that looks like a generic dashboard instead of a forensic tool, which the user explicitly rejected.

## 3. Constraints
- Windows host (cloud VM), Python 3.12. The existing package is `dfir` (src layout).
- **DuckDB allows only one process to hold the case database.** A second process can't read it while a run writes it. Live database views must therefore be served by the process that owns the connection.
- The agent connection is locked (`enable_external_access=false`). The console must not open a second agent store in-process; it uses cursors on the existing connection.
- Cases can hold millions of events. Every table view must be paged and filtered server-side.
- The analyst may watch the VM remotely, so the console must work in a browser over an SSH tunnel.

## 4. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | Web console served by a local Python server | Full control of look and feel, prototype carries over, remote viewing works; two parts to build |
| B | Native Qt desktop app (PySide6) | Real app window; local only, rich tables and live feeds cost more, prototype doesn't carry over |
| C | Streamlit / Gradio | Fastest; looks like a dashboard, fights per-phase tabs, drawers and streaming |
| **A + window** | **A, opened in a native window via pywebview** | **App feel and browser access from one codebase** |

**Chosen: A + window.** The user leaned towards "a program or application" but was open to a web console, and left the final call to the designer.

## 5. Design

### 5.1 Activity log (the foundation)

**File.** `<case folder>/logs/activity.jsonl`: append-only JSON lines, UTF-8, `\n`. One record per action, or per action start and end.

**Record schema**

| Field | Type | Meaning |
|---|---|---|
| `seq` | int | Monotonic sequence number within the case |
| `run_id` | str | ID of this `dfir run` invocation (UTC timestamp-based) |
| `ts_start`, `ts_end` | ISO-8601 UTC | When the action started and ended (`ts_end` null on a start record) |
| `duration_s` | float | `ts_end - ts_start` |
| `phase` | enum | `identification`, `preservation`, `examination`, `analysis`, `reporting`, or `system` for deps/config |
| `kind` | enum | `phase_started`, `phase_finished`, `step_started`, `step_finished`, `agent_started`, `agent_step`, `agent_tool_call`, `finding_recorded`, `finding_verified`, `artifact_written`, `stage_failed`, `case_opened`, `run_finished` |
| `actor` | str | `tool:hayabusa`, `tool:dissect.target`, `agent:lead`, `system:intake`, `system:verifier`, `system:report` |
| `action` | str | Short verb phrase, e.g. `scan_evtx`, `hash`, `identify`, `sql`, `record_finding` |
| `evidence_id` | str or null | The evidence item concerned |
| `tool`, `tool_version` | str | |
| `command` | list[str] | The exact argv or call description |
| `inputs` | list[obj] | `{path, evidence_id, sha256}` |
| `outputs` | list[obj] | `{path, folder, file, format, size_bytes, sha256, rows}` |
| `status` | enum | `started`, `done`, `partial`, `failed`, `skipped` |
| `message` | str | A human-readable one-liner (shown in feeds) |
| `error` | str or null | |
| `details` | obj | Extra data by kind. For an agent tool call: args, result size and is_error. For a finding: id, title, severity, event_ids. For an agent: model and step budget. |

**Rules**
- **Single writer.** Only the main process appends, through one `ActivityLog` class, with a thread lock and flush plus `os.fsync` per record. Parser child processes don't write. They return their output descriptions in `StepOutput.outputs`, and the runner logs `step_started`/`step_finished` around each step.
- **Hashing outputs.** Output SHA-256 and size are computed **inside the child process** that produced the files, before it returns. That keeps the work in parallel and off the main process, so the pipeline isn't slowed noticeably. A completeness test runs a fixture case and diffs every file under the case directory against the logged outputs. Any unlogged file fails the test.
- **Every file the system writes appears in some record's `outputs`.** That covers manifest, state files, rows.jsonl, tool output CSVs, extracted EVTX, transcripts, report files and exports. `format` comes from the writer, for example `jsonl`, `csv`, `evtx`, `md`, `json` or `duckdb`. The writer declares it; it is not guessed from the extension. Output SHA-256 is computed for every file. For directories such as extracted EVTX, the record has one entry per file.
- `01_evidence/custody.log` stays as the short integrity record. Each custody line gains `activity_seq` pointing to its full activity record.
- **Export.** At run end, the report stage writes `07_reports/final/activity_log.csv` (flattened, one row per output file) and `07_reports/final/activity_log.md` (a chronological table per phase). Both are atomic writes, and both are themselves logged as `artifact_written`.
- **Phase state is derived from the log,** not stored separately. `phase_started` and `phase_finished` records bound each phase. Phases may overlap, for example Analysis starting while slow Examination steps still run.

### 5.1a Per-phase logs

Alongside the master `activity.jsonl`, every phase gets its own detailed log folder, written live as the phase runs:

```
<case folder>/logs/
  1-identification/   phase.log  phase.jsonl
  2-preservation/     phase.log  phase.jsonl
  3-examination/      phase.log  phase.jsonl  tools/<evidence>-<step>-<run_id>.log
  4-analysis/         phase.log  phase.jsonl  agents/<agent>-<run_id>.log
  5-reporting/        phase.log  phase.jsonl
```

- **`phase.jsonl`** holds exactly that phase's activity records, in the same schema, written by the same `ActivityLog` call, which routes each record to the master log and to its phase log.
- **`phase.log`** is the human-readable detailed log. Each action is a multi-line block:
  - header: `[2026-12-04T10:12:30Z → 10:13:11Z | 41s] examination · tool:hayabusa 4.5.1 · scan_evtx · E001 · done`
  - the full command line;
  - every input, with path and SHA-256;
  - every output, with full path, folder, file name, format, size, SHA-256 and rows;
  - notes and errors;
  - the last 50 lines of the tool's own console output.
  - Phase start and end blocks summarise the phase: counts, duration, failures.
- **What each phase's log adds beyond the master record:**

| Phase | Extra detail |
|---|---|
| ① Identification | For every file: signature bytes matched, kind decided, OS/FS detected, playbook chosen and why, skipped or unsupported reasons |
| ② Preservation | Per item: bytes hashed, duration, SHA-256 and MD5, segments included, changed-evidence detection with old and new size and mtime |
| ③ Examination | `tools/*.log` keeps the **complete** stdout and stderr of every tool run. For Dissect, every plugin with its records written or skip reason. Rows loaded into the database per step. |
| ④ Analysis | `agents/*.log` keeps every step of every agent: model, the assistant text, each tool call with full arguments, the result (truncated as the agent saw it), token usage, findings recorded, the stop reason. This is the readable twin of `agents/*.jsonl`. |
| ⑤ Reporting | Per finding: verifier decision and reason (which event ids were missing). Every report file written with path, format and hash. Any locked-file fallbacks. |

- **Consistency.** Every phase log file, and every tool and agent log, is itself registered as an output in the activity log. The completeness test covers them.
- **In the console.** Every phase tab has a **Phase log** panel. It streams `phase.log` live with a level and evidence filter, and has buttons to open or download the phase's log files. Tool rows and agent cards link straight to their own `tools/…` or `agents/…` log.
- **At run end** the final-report folder (`07_reports/final/`) also gets `07_reports/final/phase_logs.zip`, all five phase folders zipped and hashed, for handing over.

**Mapping of existing stages to phases**

| Phase | What it covers |
|---|---|
| ① Identification | deps check, case open, `build_manifest`/identify, routing to playbooks |
| ② Preservation | intake hashing of playbook-less items, plus the pipeline `hash` steps |
| ③ Examination | all other pipeline steps (Dissect, EVTX extract, Hayabusa, and later the EZ tools, Volatility and others) |
| ④ Analysis | the lead agent, and later the specialists and correlation agent |
| ⑤ Reporting | the verifier, report writing and activity-log export |

### 5.2 Console server

- **Command.** `dfir gui [--case-root cases] [--browser] [--port N]` starts a FastAPI app on uvicorn.
  - It binds `127.0.0.1` only, with a random access token.
  - Default: opens a pywebview native window titled "DFIR Agent" pointed at `http://127.0.0.1:<port>/?token=…`.
  - With `--browser`: prints the URL and opens the default browser. Remote use is via an SSH tunnel.
- **Process model.** Every run is its own process, and the console only observes. This is the designer's call; it resolves the database-locking, crash and concurrency questions together.
  - **Runs.** A run is always a separate `dfir run` process, whether started from the CLI or from the console's New case form. `POST /api/cases` spawns `dfir run …` detached. Closing the console window **never stops a run**, which matters for unattended work. Several cases can run at once, one process each, capped by `settings.max_concurrent_runs` (default 2).
  - **Run lock.** A run takes `<case folder>/_system/state/run.lock`, holding its PID, start time and run_id, and refuses to start if a live run holds it. That prevents a CLI run and a console run on the same case. A stale lock, where the PID is no longer alive, is taken over with an activity record.
  - **Case data service.** Each run process starts a small read-only HTTP service on `127.0.0.1` with a random port and token. It writes both to `<case folder>/_system/state/service.json`, which is readable only through the console.
    - It serves the database-backed queries (timeline, findings with cited rows, event lookups) through a `StoreBroker`. The broker holds whichever connection is current: the loader connection during Examination, the agent connection during Analysis and Reporting.
    - Each query takes `broker.cursor()`, and at most 4 queries run at once (semaphore), so the run's own work is never starved.
    - Queries are fixed and parameterised, with no arbitrary SQL. The orchestrator (`cli.py run` refactored into `dfir/orchestrator.py`) owns the broker and the service.
  - **Console.** The console server proxies database-backed requests to the run's case data service while a run is live. When no run holds the case, it opens `_system/case.duckdb` itself with a read-only connection.
  - **Stop.** `POST /api/cases/{id}/stop` asks the run, through its case data service, to stop gracefully. The run finishes or kills the current steps, skips the remaining work, and still verifies and writes the report. The stop is logged as an activity record.
  - **Resume.** "Re-run" in the console starts `dfir run` on the existing case, which resumes as the CLI already does.
- **Which run the console shows.** The activity log spans every run of a case, each tagged with a `run_id`. Phase states, progress, counters and the Live overview show the **latest run**. The Activity Log, Agents and Custody views default to the latest run and have a run filter. Findings and the Timeline show the whole case. Cases created before this feature have no activity log; they show "no activity log (case predates the console)", with the database views still available. There is no backfill.
- **Large activity logs.** The console keeps a per-case in-memory index of activity records, built by tailing `activity.jsonl` from a remembered byte offset. Filters and paging run on that index server-side. Replay streams records in pages.
- **Endpoints** (all JSON, all read-only except creating a case):

| Endpoint | Returns |
|---|---|
| `GET /api/cases` | Cases list: status, phase, started, counts |
| `GET /api/cases/{id}` | Summary and derived phase states |
| `GET /api/cases/{id}/activity?after_seq=&phase=&actor=&evidence_id=&kind=&limit=` | Paged activity log |
| `GET /api/cases/{id}/stream` | Server-Sent Events: new activity records as they are appended, after a `Last-Event-ID`/`seq` |
| `GET /api/cases/{id}/evidence` | Manifest |
| `GET /api/cases/{id}/steps` | Steps with status, rows, elapsed, command, outputs |
| `GET /api/cases/{id}/agents` | Agents derived from activity |
| `GET /api/cases/{id}/agents/{name}/trail?after=` | Paged transcript |
| `GET /api/cases/{id}/findings` | Findings |
| `GET /api/cases/{id}/findings/{fid}` | Finding with its cited event rows |
| `GET /api/cases/{id}/timeline?from=&to=&host=&user=&artifact=&q=&page=&page_size=` | Server-side paged, max 500 per page |
| `GET /api/cases/{id}/custody` | Custody log |
| `GET /api/cases/{id}/files?path=` | Download of a case output file. Only under the case dir, path-validated, served as an attachment, never rendered. |
| `POST /api/cases` | `{case, evidence_paths[], brief}`. Validates like the CLI (case id rules, paths exist) and starts the run. |

- **Security**
  - Every request needs the token. The token arrives once in the launch URL. The console then exchanges it for an `HttpOnly`, `SameSite=Strict` cookie and redirects to the bare URL, so the token doesn't stay in the address bar or history. API calls and the SSE `EventSource` authenticate with that cookie.
  - Responses send `Content-Security-Policy: default-src 'self'` and `X-Content-Type-Options: nosniff`.
  - File download is restricted to the case directory and sent as `Content-Disposition: attachment`.
  - The evidence path for a new case is only read, never served.

### 5.3 Console front end

- **Stack.** React + TypeScript, built with Vite.
  - The built bundle ships as package data (`src/dfir/console/static/`), so the VM runtime needs no Node.js. Node is needed only to rebuild the UI.
  - All untrusted text is rendered as text (React escaping). `dangerouslySetInnerHTML` is forbidden, and a lint rule enforces this.
- **Visual design** follows the approved prototype (`docs/design/console-prototype.html`): dark forensic theme, the colour tokens from the prototype, and severity and status pills.
- **Layout**
  - **Header:** case name, run status, elapsed time, and counters (agents active, tools running, events, findings), plus a case switcher.
  - **Phase bar:** five phase cards with progress, an info line, and a pulsing dot when active. Clicking a card opens that phase in its own tab, or focuses it if already open.
  - **Workspace bar:** Evidence, Timeline, Findings, Agents, Custody and Activity Log, each opening as a tab.
  - **Tab strip:** a permanent **Live overview** tab plus closable tabs. The open tabs are remembered per case in localStorage.
  - **Side drawer:** details for a tool run, agent, finding or activity record.
- **Phase screens**

| Phase | Shows |
|---|---|
| ① Identification | Evidence table: ID, file, type, OS/FS, size, playbook, status, notes (unsupported, encrypted) |
| ② Preservation | Per-item hash status and values, read-only/unchanged state, live custody feed |
| ③ Examination | Steps done/total, running, failed, rows loaded; worker slots with the tool in each; tool-run table (tool, evidence, status, rows, elapsed, timeout). A row opens the drawer with command, version, log tail and output files (path, format, size, SHA-256, download link). |
| ④ Analysis | Agent cards (role, model, status, current action from the latest record, steps used/budget); hypotheses once they exist (milestone 2); live feed of agent steps and findings. An agent card opens its reasoning trail and tool calls. |
| ⑤ Reporting | Verified, rejected and draft counts with reasons; MITRE coverage; output files with download links; report preview rendered from `report.md` as escaped text in a Markdown renderer with raw HTML disabled |

- **Workspace views**
  - **Evidence:** as ① Identification.
  - **Timeline:** server-paged table with filters (time range, host, user, artifact, text). Cited events show the findings that cite them.
  - **Findings:** sortable table. A finding opens its cited rows.
  - **Agents:** all agents across runs.
  - **Custody:** the custody log.
  - **Activity Log:** the full log, filterable by phase, actor, evidence, kind and status. Every output path is shown with its format and a copy-path button.
- **Live updates.** One SSE connection per open case. The UI applies records incrementally, never re-rendering whole lists, so clicks are never lost (a lesson from the prototype). It reconnects with `Last-Event-ID`.
- **Replay.** A finished case loads its full activity log. A time scrubber on the Live overview can step the overview through history; it is optional for v1, see §7.

### 5.4 Changes to existing code
- `ActivityLog` class (`dfir/activity.py`). The orchestrator, runner, intake, agent loop, verifier and report writer receive it and log through it.
- `StepOutput.outputs: list[OutputFile]`. Every parser declares its files and their formats. The runner computes size and SHA-256.
- The agent loop logs `agent_started`, each `agent_step` and each `agent_tool_call`. `record_finding` logs `finding_recorded`, and the verifier logs `finding_verified`.
- `cli.py run` becomes a thin wrapper over `orchestrator.run_case(...)`, which the console also calls.
- `01_evidence/custody.log` lines gain `activity_seq`.
- New dependencies: fastapi, uvicorn, pywebview. These are pinned and added to the dependency registry. pywebview needs the Edge WebView2 runtime, which is present on Windows 10/11 and Server 2022; the doctor checks for it.

## 6. Build order
1. **Activity log and per-phase logs end to end.**
   - `ActivityLog`, the schema and the phase mapping.
   - Instrument intake, runner, parsers (`outputs`), agent loop, verifier and report.
   - CSV and Markdown export, and `activity_seq` in custody.
   - Tests that every file written under the case dir appears in the log.
2. **Orchestrator refactor** (`cli.py` → `orchestrator.run_case`), plus the run lock, `StoreBroker`, the per-run case data service and graceful stop.
3. **Console server:** read endpoints, the proxy to the case data service, the SSE stream, the token and cookie, file download, and the New case, Stop and Re-run endpoints.
4. **Front-end shell:** header, phase bar, tabs, drawer, Live overview, against the real API.
5. **Phase screens ①–⑤.**
6. **Workspace views:** Evidence, Timeline (paged), Findings, Agents, Custody, Activity Log.
7. **Desktop window** (pywebview) plus `--browser` mode, plus doctor checks.

## 6a. Testing
- **Python:** pytest for the activity log, the orchestrator, the case data service and the console API (FastAPI TestClient), including token, cookie, file-download path validation and the run lock.
- **Front end:** Vitest + React Testing Library for components, including a test that untrusted text containing `<script>` and markdown links renders inert.
- **End to end:** one Playwright smoke test against a generated fixture case covers the phase bar, opening a phase tab, the tool drawer, a finding with its cited rows, and the Activity Log filter. Real-data check: the three sample images in `images/` and, when available, a public Windows E01.

## 7. Left to the builder
- Exact React component structure, state management (plain React state/context is fine) and charting.
- Exact SSE batching and throttling.
- Whether the replay time scrubber ships in v1 (nice to have).
- Visual polish details within the prototype's look.
- Port selection strategy.

## 8. Calls made by the designer (check these)
- A web UI in a pywebview desktop window, with browser mode for remote viewing.
- React + TypeScript + Vite, with the built bundle shipped in the package so the VM needs no Node.
- **Runs and the console are separate processes.**
  - Every run is its own `dfir run` process, and closing the console never stops a run.
  - Up to 2 cases run at once by default.
  - A lockfile prevents two runs on one case.
  - Each run serves its own database views through a small local service, and the console proxies to it.
  - The console has Stop and Re-run, but no other steering.
- **What the console shows across reruns.** Live status is for the latest run; findings and the timeline cover the whole case; cases older than this feature get no backfill of their activity log.
- **Token handling.** The token is swapped for an HttpOnly cookie after first load.
- **Output hashing.** Hashes are computed in the child process, and a test checks that every file in the case directory is logged.
- The activity log is the single source of truth for live status and phase state.
- Server-Sent Events rather than WebSockets (one-way, simpler, works over plain HTTP).
- Read-only console apart from "New case". No steering or editing in v1.
- Every written file is logged with a format declared by its writer and its SHA-256.
