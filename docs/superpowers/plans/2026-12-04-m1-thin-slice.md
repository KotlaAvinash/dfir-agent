# DFIR Agent — Milestone 1 (Thin Slice) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `dfir run --case X --brief brief.md image.E01` takes a Windows disk image end to end, with no human input: intake → Dissect + Hayabusa → DuckDB → lead agent → deterministic verifier → markdown report.

**Architecture:** Deterministic parsing runs in a process pool. Each step writes JSONL rows, which the main process loads into one DuckDB file. One lead agent drives a provider-neutral tool-calling loop (Anthropic or OpenAI-compatible) over read-only query tools and records findings that cite event IDs. A deterministic verifier keeps only findings whose citations exist, and a report renderer writes the outputs.

**Tech Stack:** Python 3.12, dissect (dissect.target), DuckDB, Hayabusa (GitHub release binary), anthropic SDK, openai SDK (for OpenAI-compatible providers), typer, PyYAML, pytest. Windows-native; PowerShell install script.

**Spec:** `docs/superpowers/specs/2026-12-04-dfir-agent-design.md`. This plan covers spec §6 milestone 1 only. Milestones 2–6 get their own plans.

## Global Constraints

- Windows-native host (spec §5.1). No Docker. Code uses `pathlib` only and must also run on Linux.
- Python 3.12 venv created by `install.ps1` (`py -3.12`); `requires-python = ">=3.11,<3.14"`.
- Evidence is opened **read-only**. Nothing is ever written next to the evidence. All writes go under `cases/<case-id>/`.
- Case layout: `cases/<case-id>/{brief.md, manifest.json, custody.log, work/, case.duckdb, state/, agents/, report/}`.
- `custody.log` is append-only JSON lines: `{ts_utc, action, tool, tool_version, args, input_sha256, outputs}`.
- All timestamps are stored in UTC (`ts_utc`). The source timezone goes in `ts_source_tz` when known.
- Every finding must cite ≥1 existing `events.id`. Uncited findings are rejected.
- One failing parser step or agent error never aborts the run. A report is always written.
- No interactive prompts anywhere in `dfir run`.
- Default model for the lead role: `claude-opus-5-5` with `thinking={"type":"adaptive"}`, `output_config={"effort":"high"}`, and the server-side refusal fallback (`betas=["server-side-fallback-2026-07-01"]`, `fallbacks="default"`).
- The agent loop runs on the Messages API (manual loop), not Managed Agents. Tools must read local evidence/DB on the analysis machine, and the loop must also drive non-Anthropic providers.

## Review Focus

1. **Paths with spaces**: the repo itself lives in `F:\dfir agent`. Evidence, case and tool paths containing spaces must work in every subprocess call (Task 3, Task 6).
2. **Split EWF images** (`.E01` + `.E02`…): only `.E01` becomes an evidence item. Later segments are attached as `segments` and included in hashing, not reported as unknown evidence (Task 3).
3. **Image where Dissect finds no Windows OS or a plugin is unsupported**: the step is marked `failed`/`partial` with a note, the run continues, and the report's Limitations section lists it (Tasks 5, 6, 12).
4. **Model API failure mid-run** (429/5xx/timeout after SDK retries): the agent ends with `status="model_error"`. Findings already recorded are kept, verified and reported, and the report notes the failure (Tasks 9, 10, 13).
5. **Re-running `dfir run` on the same case**: completed steps are skipped and no rows are duplicated (Task 5).

---

## File Structure

```
pyproject.toml                 package + deps + pytest config
install.ps1                    venv + deps + tool downloads
config/settings.yaml           workers, tool paths, dissect plugin list, caps
config/models.yaml             role -> ordered provider list
prompts/lead.md                lead agent system prompt
src/dfir/
  __init__.py
  cli.py                       typer app: run, doctor
  settings.py                  load settings/models yaml -> dataclasses
  doctor.py                    tool presence checks
  case.py                      Case: dirs, brief, state files
  custody.py                   append-only custody log
  intake/identify.py           magic-byte identification
  intake/hashing.py            streaming hashes
  intake/manifest.py           EvidenceItem, Manifest, build_manifest
  store/schema.py              DDL, open_store
  store/loader.py              JSONL rows -> tables
  pipeline/base.py             Parser protocol, StepContext, StepOutput, registry
  pipeline/playbooks.py        load YAML playbooks
  pipeline/runner.py           DAG execution, process pool, resume
  playbooks/windows_disk.yaml
  parsers/hash_step.py
  parsers/dissect_windows.py
  parsers/hayabusa.py
  llm/types.py                 ToolSpec, ToolCall, ToolResult, Turn, Conversation, ChatModel
  llm/fake.py                  scripted backend for tests
  llm/anthropic_backend.py
  llm/openai_backend.py
  llm/router.py                role -> ChatModel with start-of-conversation fallback
  agents/tools.py              ToolBox: sql, search, timeline, detections, record_finding
  agents/loop.py               run_agent
  agents/lead.py               build_case_context, run_lead
  verify/deterministic.py
  report/markdown.py
tests/ (mirrors src; fixtures in tests/fixtures/)
```

---

### Task 0: Project scaffold, install script, doctor

**Files:**
- Create: `pyproject.toml`, `install.ps1`, `.gitignore`, `config/settings.yaml`, `src/dfir/__init__.py`, `src/dfir/settings.py`, `src/dfir/doctor.py`
- Test: `tests/test_settings.py`, `tests/test_doctor.py`

**Interfaces:**
- Produces:
  - `Settings` dataclass: `workers: int`, `tools: dict[str, Path]` (key `"hayabusa"`), `dissect_plugins_fast: list[str]`, `sql_row_cap: int` (default 200), `tool_output_chars: int` (default 20000), `agent_max_steps: int` (default 60), `step_timeout_s: int` (default 7200)
  - `load_settings(path: Path) -> Settings` (relative tool paths resolve against the repo root, i.e. the settings file's parent's parent)
  - `check_tools(settings: Settings) -> list[ToolCheck]`; `ToolCheck(name: str, ok: bool, detail: str)`. Checks: python version, `import dissect.target`, `import duckdb`, the hayabusa exe exists and `--help` exits 0, and the Hayabusa rules dir is non-empty.

- [ ] **Step 1:** `git init`, add `.gitignore` (`.venv/`, `cases/`, `tools/`, `__pycache__/`, `*.duckdb`).
- [ ] **Step 2: Write failing tests**

```python
def test_load_settings_resolves_tool_paths(tmp_path):
    (tmp_path/"config").mkdir()
    (tmp_path/"config/settings.yaml").write_text(
        "workers: 4\ntools:\n  hayabusa: tools/hayabusa/hayabusa.exe\n"
        "dissect_plugins_fast: [evtx, prefetch]\n")
    s = load_settings(tmp_path/"config/settings.yaml")
    assert s.workers == 4
    assert s.tools["hayabusa"] == tmp_path/"tools/hayabusa/hayabusa.exe"
    assert s.sql_row_cap == 200 and s.tool_output_chars == 20000

def test_doctor_reports_missing_hayabusa(tmp_path):
    s = Settings(workers=1, tools={"hayabusa": tmp_path/"nope.exe"}, dissect_plugins_fast=[])
    checks = {c.name: c for c in check_tools(s)}
    assert checks["hayabusa"].ok is False
    assert "not found" in checks["hayabusa"].detail
```

- [ ] **Step 3:** Run `.venv\Scripts\python -m pytest tests/test_settings.py tests/test_doctor.py -v` → FAIL (import error).
- [ ] **Step 4:** Write `pyproject.toml` (src layout, deps: `dissect`, `duckdb`, `pyyaml`, `typer`, `anthropic`, `openai`; dev: `pytest`; console script `dfir = "dfir.cli:app"`; pytest marker `slow`). Write `install.ps1`: create `.venv` with `py -3.12` (install Python 3.12 with `winget install Python.Python.3.12` if missing), `pip install -e .[dev]`, `pip freeze > requirements.lock`, download the latest Hayabusa Windows x64 release zip from the GitHub releases API into `tools\hayabusa\`, run its rule-update command, then run `dfir doctor`. Implement `settings.py` and `doctor.py`.
- [ ] **Step 5:** Run the tests → PASS.
- [ ] **Step 6:** Commit `feat: project scaffold, settings, doctor`.

---

### Task 1: Case directory and custody log

**Files:**
- Create: `src/dfir/case.py`, `src/dfir/custody.py`
- Test: `tests/test_case.py`

**Interfaces:**
- Produces:
  - `Case.open(root: Path, case_id: str) -> Case` creates the layout if missing and is idempotent. Attributes: `dir, work_dir, state_dir, agents_dir, report_dir, db_path, manifest_path, brief_path`.
  - `Case.set_brief(text: str) -> None`; `Case.brief() -> str` (`""` if none)
  - `Case.load_state(name: str) -> dict`, `Case.save_state(name: str, data: dict) -> None`: JSON under `state/<name>.json`, written atomically (temp file + `os.replace`)
  - `Custody(path: Path).record(action: str, *, tool: str = "", tool_version: str = "", args: list[str] | None = None, input_sha256: str = "", outputs: list[str] | None = None) -> None`

- [ ] **Step 1: Write failing tests**

```python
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
```

- [ ] **Step 2:** Run `pytest tests/test_case.py -v` → FAIL.
- [ ] **Step 3:** Implement `case.py` and `custody.py`.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: case layout and custody log`.

---

### Task 2: Evidence identification

**Files:**
- Create: `src/dfir/intake/__init__.py`, `src/dfir/intake/identify.py`
- Test: `tests/intake/test_identify.py`

**Interfaces:**
- Produces: `identify(path: Path) -> Identification`, where `Identification(kind: str, encrypted: bool, notes: list[str])`.
  `kind` is one of: `ewf, ewf_segment, raw_disk, vmdk, vhd, vhdx, evtx, registry_hive, memory, archive, cloudtrail_json, text_log, unknown`.

Signatures (offset → bytes) the implementation must use:

| kind | check |
|---|---|
| ewf | `b"EVF\x09\x0d\x0a\xff\x00"` @0 or `b"EVF2\r\n\x81\x00"` @0; suffix `.E02`+ / `.Ex02`+ → `ewf_segment` |
| vmdk | `b"KDMV"` @0, or a text file starting `# Disk DescriptorFile` |
| vhdx | `b"vhdxfile"` @0 |
| vhd | `b"conectix"` @ size-512 |
| evtx | `b"ElfFile\x00"` @0 |
| registry_hive | `b"regf"` @0 |
| raw_disk | `0x55AA` @510, or `b"EFI PART"` @512, or `b"NTFS    "` @3, or ext magic `b"\x53\xef"` @1080, or `b"XFSB"` @0, or `b"_BHRfS_M"` @0x10040 |
| encrypted (flag, kind raw_disk) | `b"-FVE-FS-"` @3 (BitLocker), `b"LUKS\xba\xbe"` @0 |
| memory | LiME `b"EMiL"` @0, `b"PAGEDU64"`/`b"PAGEDUMP"` @0, or extension in `.mem .vmem .lime .dmp` with no disk signature |
| archive | `PK\x03\x04`, `7z\xbc\xaf\x27\x1c`, `\x1f\x8b` |
| cloudtrail_json | JSON (optionally gzip) with a top-level `Records` list whose first item has `eventSource` |
| text_log | first 64 KiB ≥95% printable UTF-8 |

- [ ] **Step 1: Write failing tests.** Build tiny synthetic files in `tmp_path` with the signature bytes at the right offsets (one test per row, parametrised), plus:

```python
def test_bitlocker_flagged_encrypted(tmp_path):
    p = tmp_path/"vol.dd"; b = bytearray(4096); b[3:11] = b"-FVE-FS-"; p.write_bytes(b)
    r = identify(p); assert r.kind == "raw_disk" and r.encrypted

def test_e02_is_segment(tmp_path):
    p = tmp_path/"disk.E02"; p.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + bytes(100))
    assert identify(p).kind == "ewf_segment"

def test_mbr_disk_with_mem_extension_is_disk(tmp_path):
    p = tmp_path/"x.mem"; b = bytearray(1024); b[510:512] = b"\x55\xaa"; p.write_bytes(b)
    assert identify(p).kind == "raw_disk"
```

- [ ] **Step 2:** Run `pytest tests/intake/test_identify.py -v` → FAIL.
- [ ] **Step 3:** Implement `identify` (reads only the needed byte ranges, opens the file `rb`).
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: evidence identification`.

---

### Task 3: Hashing and manifest

**Files:**
- Create: `src/dfir/intake/hashing.py`, `src/dfir/intake/manifest.py`
- Test: `tests/intake/test_manifest.py`

**Interfaces:**
- Consumes: `identify` (Task 2), `Case` (Task 1)
- Produces:
  - `hash_files(paths: list[Path], chunk: int = 8 << 20) -> tuple[str, str]` returns (sha256, md5) over the concatenated files in order
  - `EvidenceItem` dataclass: `evidence_id: str` (`"E001"`…), `path: Path`, `segments: list[Path]`, `kind: str`, `encrypted: bool`, `size: int`, `sha256: str | None`, `md5: str | None`, `playbook: str | None`, `status: str` (`"pending" | "unsupported" | "encrypted"`), `notes: list[str]`
  - `Manifest(items: list[EvidenceItem])` with `save(path)`, `Manifest.load(path)`, `get(evidence_id)`
  - `build_manifest(inputs: list[Path], existing: Manifest | None = None) -> Manifest`: walks directories recursively, attaches EWF segments (`disk.E02…` beside `disk.E01`, sorted) to their `.E01` item, and assigns playbooks (`ewf|raw_disk|vmdk|vhd|vhdx` → `"windows_disk"`; every other kind → `None` with `status="unsupported"` and the note `"no M1 playbook for <kind>"`; `encrypted` → `status="encrypted"`). Items already in `existing` (same resolved path) keep their ID. New items get the next ID. Hashing is **not** done here (it's a pipeline step).

- [ ] **Step 1: Write failing tests**

```python
def test_ewf_segments_attached_and_ids_stable(tmp_path):
    ev = tmp_path/"ev dir"; ev.mkdir()
    for s in ("E01","E02","E03"):
        (ev/f"disk.{s}").write_bytes(b"EVF\x09\x0d\x0a\xff\x00"+bytes(64))
    (ev/"notes.txt").write_text("hello analyst")
    m = build_manifest([ev])
    disk = [i for i in m.items if i.kind == "ewf"]
    assert len(disk) == 1 and [p.name for p in disk[0].segments] == ["disk.E02","disk.E03"]
    assert disk[0].playbook == "windows_disk"
    assert not any(i.kind == "ewf_segment" for i in m.items)
    m2 = build_manifest([ev], existing=m)
    assert [i.evidence_id for i in m2.items] == [i.evidence_id for i in m.items]

def test_hash_files_concatenates(tmp_path):
    a, b = tmp_path/"a", tmp_path/"b"; a.write_bytes(b"ab"); b.write_bytes(b"c")
    assert hash_files([a, b])[0] == hashlib.sha256(b"abc").hexdigest()

def test_manifest_roundtrip(tmp_path): ...  # save/load equality, Paths preserved
```

- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: manifest with EWF segment grouping`.

---

### Task 4: DuckDB store and row loader

**Files:**
- Create: `src/dfir/store/schema.py`, `src/dfir/store/loader.py`
- Test: `tests/store/test_store.py`

**Interfaces:**
- Produces:
  - `open_store(path: Path) -> duckdb.DuckDBPyConnection` creates all spec §5.4 tables if missing (`events, entities, entity_events, detections, artifacts, hypotheses, leads, findings`) with sequences for integer IDs. `events.extra` is JSON. `detections.mitre` and `findings.mitre` are `VARCHAR[]`. `detections.event_ids` and `findings.event_ids` are `BIGINT[]`. `findings` also has `verify_note VARCHAR` (used by Task 12).
  - Row format (one JSON object per line in `rows.jsonl`):
    - `{"kind":"event", "ts_utc": ISO8601|null, "ts_source_tz": str|null, "host", "artifact", "event_type", "user", "process", "pid", "parent_process", "src_ip", "dst_ip", "object_path", "action", "message", "extra": {...}, "raw_ref": str}` (missing keys → NULL)
    - `{"kind":"detection", "rule_id", "rule_name", "severity", "mitre": [...], "event": {<event row without kind>}}`: inserts the event, then a detection whose `event_ids=[that event id]`
  - `load_rows(con, rows_file: Path, evidence_id: str, parser: str) -> int` returns the number of events inserted. Runs in one transaction. Uses DuckDB's `read_json` into a staging table for bulk speed when the file has more than 10k lines, and row inserts otherwise.
  - `delete_rows(con, evidence_id: str, parser: str) -> None` deletes that step's events and detections (used before a reload).

- [ ] **Step 1: Write failing tests**

```python
def test_load_events_and_detection(tmp_path):
    con = open_store(tmp_path/"c.duckdb")
    rows = tmp_path/"rows.jsonl"
    rows.write_text("\n".join(json.dumps(r) for r in [
        {"kind":"event","ts_utc":"2024-03-01T10:00:00Z","artifact":"prefetch","message":"EVIL.EXE run","raw_ref":"E001:prefetch:EVIL.EXE-1.pf"},
        {"kind":"detection","rule_id":"r1","rule_name":"Mimikatz","severity":"high","mitre":["T1003"],
         "event":{"ts_utc":"2024-03-01T10:01:00Z","artifact":"hayabusa","message":"mimikatz","raw_ref":"E001:Security.evtx:4688#991"}},
    ]))
    assert load_rows(con, rows, "E001", "test") == 2
    assert con.sql("select count(*) from detections").fetchone()[0] == 1
    ev_id = con.sql("select event_ids[1] from detections").fetchone()[0]
    assert con.sql(f"select artifact from events where id={ev_id}").fetchone()[0] == "hayabusa"
    assert con.sql("select evidence_id, parser from events limit 1").fetchone() == ("E001","test")

def test_timestamps_stored_utc(tmp_path):  # "2024-03-01T12:00:00+02:00" -> 10:00 UTC
def test_delete_rows_then_reload_no_duplicates(tmp_path):
```

- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: duckdb store and row loader`.

---

### Task 5: Parser framework, playbooks, pipeline runner with resume

**Files:**
- Create: `src/dfir/pipeline/base.py`, `src/dfir/pipeline/playbooks.py`, `src/dfir/pipeline/runner.py`, `src/dfir/playbooks/windows_disk.yaml`, `src/dfir/parsers/__init__.py`, `src/dfir/parsers/hash_step.py`
- Test: `tests/pipeline/test_runner.py`

**Interfaces:**
- Consumes: `Case`, `Custody`, `Manifest`/`EvidenceItem`, `hash_files`, `open_store`, `load_rows`, `delete_rows`, `Settings`
- Produces:
  - `StepContext(case_dir: Path, work_dir: Path, settings: Settings, dep_artifacts: dict[str, dict])`, where `work_dir = case/work/<evidence_id>/<step_id>` and `dep_artifacts` maps each dependency step ID to its `StepOutput.artifacts`
  - `StepOutput(status: str ("done"|"partial"|"failed"), rows_file: Path | None, artifacts: dict, notes: list[str], tool: str = "", tool_version: str = "")`
  - `Parser` protocol: `name: str`; `run(item: EvidenceItem, ctx: StepContext) -> StepOutput`. Must be picklable and side-effect free outside `ctx.work_dir`.
  - `register(parser_cls)` decorator; `get_parser(name: str) -> Parser`
  - Playbook YAML: `name`, `steps: [{id, parser, needs: [ids], tier: fast|deep}]`. `load_playbook(name: str) -> Playbook` reads from `src/dfir/playbooks/`.
  - `run_pipeline(case: Case, manifest: Manifest, settings: Settings, con) -> list[StepRecord]`, where `StepRecord(evidence_id, step_id, status, notes)`. Runs ready steps across all items on a `ProcessPoolExecutor(settings.workers)`. A step becomes ready when all its `needs` are `done`/`partial`. A dependency that failed marks the step `skipped` with a note. Each step gets a per-step timeout (`settings.step_timeout_s`); an exception or timeout becomes `failed`. After each step: `delete_rows` + `load_rows` (main process only), a custody record, and the status saved to `state/steps.json`. On start, steps already `done`/`partial` in `state/steps.json` are skipped, and their artifacts are reloaded from `state/artifacts.json`.
  - `HashStep` (name `"hash"`): `hash_files([item.path, *item.segments])` and writes sha256/md5 back into the manifest via the returned `artifacts={"sha256":…, "md5":…}`. The runner updates the manifest and saves it.
  - `windows_disk.yaml`: `hash` (fast), `dissect_windows` (fast), `hayabusa` (fast, needs `[dissect_windows]`).

- [ ] **Step 1: Write failing tests** using two test-only parsers registered in the test module (`ok_parser` writes 3 event rows; `boom_parser` raises) and a test playbook written to a temp playbook dir (make `load_playbook` accept an optional `dirs` override):

```python
def test_failed_step_does_not_stop_others(case_with_item, settings, con):
    recs = run_pipeline(case, manifest, settings, con)   # playbook: ok(needs none), boom, after_boom(needs boom)
    st = {r.step_id: r.status for r in recs}
    assert st == {"ok": "done", "boom": "failed", "after_boom": "skipped"}
    assert con.sql("select count(*) from events").fetchone()[0] == 3

def test_rerun_skips_done_and_no_duplicates(...):
    run_pipeline(...); run_pipeline(...)
    assert con.sql("select count(*) from events").fetchone()[0] == 3
    assert custody lines for 'ok' == 1

def test_hash_step_updates_manifest(...):  # sha256 of item file lands in manifest.json
```

- [ ] **Step 2:** Run `pytest tests/pipeline -v` → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: pipeline runner with failure isolation and resume`.

---

### Task 6: Dissect Windows parser

**Files:**
- Create: `src/dfir/parsers/dissect_windows.py`
- Test: `tests/parsers/test_dissect_windows.py`, fixture `tests/fixtures/dissect_records.json`

**Interfaces:**
- Consumes: `Parser`, `StepContext`, `StepOutput`, `register`
- Produces: `DissectWindows` (name `"dissect_windows"`):
  - Opens `Target.open(item.path)` (dissect resolves EWF segments next to the `.E01`). If `target.os != "windows"` → `StepOutput(status="failed", notes=[f"OS detected: {target.os}; M1 supports windows only"])`.
  - For each plugin in `settings.dissect_plugins_fast`: iterate its records through `target.get_function(...)` or `getattr`. Plugin errors (unsupported or missing) are caught, and the plugin is noted as skipped. If any plugin produced rows and any was skipped → `partial`.
  - `record_to_row(rec: dict, plugin: str, evidence_id: str, host: str) -> dict` is a pure function and the part that is unit-tested. Rules: `ts_utc` = `rec["ts"]` if present, else the first `datetime` value; naive datetimes are treated as UTC. `user` ← first of `username, user, user_id`. `object_path` ← first of `path, target_path, filename, source`. `pid` ← `pid`. `process` ← `name` when the plugin is `prefetch`, otherwise `None`. `message` = `"<plugin>: "` + up to 8 `k=v` pairs (non-null, non-internal fields). `extra` = all fields JSON-serialised (datetimes as ISO, bytes as hex). `raw_ref` = `f"{evidence_id}:{plugin}:{rec.get('_source') or rec.get('path') or ''}#{rec.get('record_id') or rec.get('offset') or ''}"`. Fields prefixed `_` are dropped from `extra` except `_source`.
  - Extracts every `*.evtx` under `sysvol/windows/system32/winevt/logs` to `ctx.work_dir/"evtx"` (byte copy via `target.fs.path(...).open()`), and returns `artifacts={"evtx_dir": str(path), "host": hostname}`.
  - `tool_version` = `dissect.target.__version__`.
- Starting plugin list for `config/settings.yaml` (the builder verifies the names with `target-query --list` and fixes them): `evtx, prefetch, amcache, shimcache, services, runkeys, tasks, users, lnk, browser.history`.

- [ ] **Step 1: Write failing tests** against `record_to_row` using a fixture of representative record dicts (one per plugin: prefetch, evtx, runkeys, users), including a naive datetime and a bytes field:

```python
def test_prefetch_row(): r = record_to_row(PREFETCH, "prefetch", "E001", "WS01")
    assert r["ts_utc"] == "2024-03-01T10:00:00+00:00" and r["process"] == "EVIL.EXE"
    assert r["raw_ref"].startswith("E001:prefetch:") and r["host"] == "WS01"
def test_bytes_and_datetimes_json_safe(): json.dumps(record_to_row(...))  # no TypeError
def test_message_truncated_to_8_fields(): ...
```

  Plus `@pytest.mark.slow test_real_image(...)`, skipped unless the env var `DFIR_TEST_E01` points to an image: run the step and assert `status in {"done","partial"}`, `rows_file` is non-empty, and `evtx_dir` holds at least one `.evtx`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS (the slow test is skipped without the image).
- [ ] **Step 5:** Commit `feat: dissect windows parser`.

---

### Task 7: Hayabusa parser

**Files:**
- Create: `src/dfir/parsers/hayabusa.py`
- Test: `tests/parsers/test_hayabusa.py`, fixture `tests/fixtures/hayabusa_verbose.csv` (5 rows in Hayabusa's verbose-profile CSV format)

**Interfaces:**
- Consumes: `StepContext.dep_artifacts["dissect_windows"]["evtx_dir"]`
- Produces: `Hayabusa` (name `"hayabusa"`):
  - Runs `settings.tools["hayabusa"]` with `csv-timeline` on the EVTX dir, writing CSV to `ctx.work_dir/"hayabusa.csv"`. The arguments must make it non-interactive, use UTC timestamps and the `verbose` profile, and must not trigger a rule update. The builder pins the exact flags from `hayabusa csv-timeline --help` for the installed version. The command is invoked as an argument list (no shell), so paths with spaces work. Its stdout and stderr are saved to `ctx.work_dir/"hayabusa.log"`.
  - If there's no `evtx_dir` or it has no files → `status="failed"`, note `"no EVTX to scan"`.
  - `csv_to_rows(csv_path: Path, evidence_id: str) -> Iterator[dict]` (pure, unit-tested) yields `kind:"detection"` rows: `rule_id` ← `RuleID` if present, else `RuleTitle`; `rule_name` ← `RuleTitle`; `severity` ← `Level` normalised to `info|low|medium|high|critical` (`crit`→`critical`, `med`→`medium`); `mitre` ← the `T\d{4}(\.\d{3})?` tokens from `MitreTags`/`MitreTactics`. The event has `ts_utc` ← `Timestamp`, `host` ← `Computer`, `artifact` = `"hayabusa"`, `event_type` = `f"{Channel}:{EventID}"`, `message` = `f"{RuleTitle} | {Details}"`, `extra` = the whole row, and `raw_ref` = `f"{evidence_id}:{Channel}:{EventID}#{RecordID}"`.

- [ ] **Step 1: Write failing tests**

```python
def test_csv_to_rows_maps_fields():
    rows = list(csv_to_rows(FIXTURE, "E001"))
    assert len(rows) == 5 and all(r["kind"] == "detection" for r in rows)
    r = rows[0]
    assert r["severity"] in {"info","low","medium","high","critical"}
    assert r["event"]["raw_ref"].startswith("E001:")
    assert all(t.startswith("T") for t in r["mitre"])
def test_missing_evtx_dir_fails_cleanly(tmp_path, settings): ...
```

- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: hayabusa parser`.

---

### Task 8: LLM layer — types, fake, Anthropic, OpenAI-compatible, router

**Files:**
- Create: `src/dfir/llm/{__init__,types,fake,anthropic_backend,openai_backend,router}.py`, `config/models.yaml`
- Test: `tests/llm/test_backends.py`, `tests/llm/test_router.py`

**Interfaces:**
- Produces (`llm/types.py`):
  - `ToolSpec(name: str, description: str, input_schema: dict)`
  - `ToolCall(id: str, name: str, arguments: dict)`
  - `ToolResult(call_id: str, content: str, is_error: bool = False)`
  - `Turn(text: str, tool_calls: list[ToolCall], stop: str ("end"|"tool_use"|"max_tokens"|"refusal"), usage: dict)`
  - `class ModelError(Exception)`: raised by backends when a call has failed after the SDK's own retries
  - `Conversation` protocol: `step(user_text: str | None = None, tool_results: list[ToolResult] | None = None) -> Turn`. The conversation owns its provider-native history and appends assistant output unchanged (needed for Anthropic thinking blocks).
  - `ChatModel` protocol: `name: str`; `start(system: str, tools: list[ToolSpec]) -> Conversation`
- `FakeModel(script: list[Turn])` returns scripted turns in order and records every `step` call's inputs in `.calls`.
- `AnthropicModel(model: str, effort: str = "high", max_tokens: int = 16000)` uses `anthropic.Anthropic(max_retries=3)` and `client.beta.messages.create(model=…, max_tokens=…, system=…, tools=[{name, description, input_schema}], messages=…, thinking={"type":"adaptive"}, output_config={"effort": effort}, betas=["server-side-fallback-2026-07-01"], fallbacks="default")`. It appends `response.content` to history as-is. It maps `stop_reason` as `end_turn`→`end`, `tool_use`→`tool_use`, `max_tokens`→`max_tokens`, `refusal`→`refusal`. On `pause_turn` it re-sends automatically. Tool inputs are already parsed dicts. It wraps `anthropic.APIStatusError`/`APIConnectionError` as `ModelError`. Tool results are sent as one user message containing all `tool_result` blocks.
- `OpenAICompatModel(model: str, base_url: str, api_key: str, tool_mode: "native"|"json" = "native", max_tokens: int = 16000)` uses `openai.OpenAI(base_url=…, api_key=…, max_retries=3)` and `chat.completions.create`. In `native` mode tools are `{"type":"function","function":{name,description,parameters}}`, arguments are parsed with `json.loads`, and results are sent as `role:"tool"` messages. In `json` mode the tool list is appended to the system prompt, and the model must reply with a fenced json block, either `{"tool_calls":[{"name":…,"arguments":{…}}]}` or `{"final":"…"}`. Unparseable output → `Turn(stop="end", text=raw)`. Errors are wrapped as `ModelError`.
- `models.yaml` shape:

```yaml
roles:
  lead:
    - {provider: anthropic, model: claude-opus-5-5, effort: high}
    - {provider: openai_compat, model: "${DFIR_ALT_MODEL}", base_url_env: DFIR_ALT_BASE_URL, api_key_env: DFIR_ALT_API_KEY, tool_mode: native}
```

- `Router(models_yaml: Path, factories: dict | None = None)`; `router.for_role(role: str) -> ChatModel` returns a `FallbackModel` whose `start()` returns a conversation that, on its **first** `step`, tries providers in order and moves to the next one on `ModelError` or missing env/credentials. After the first successful step it is bound to that provider, and later errors propagate as `ModelError`. `${VAR}` and `*_env` values are read from the environment. Entries whose env vars are unset are skipped.

- [ ] **Step 1: Write failing tests** (no network: monkeypatch the SDK client objects with stubs returning canned responses):

```python
def test_anthropic_request_shape(monkeypatch):
    stub = StubAnthropic(responses=[canned(stop_reason="tool_use", tool=("sql", {"query":"select 1"}))])
    conv = AnthropicModel("claude-opus-5-5", client=stub).start("sys", [SQL_SPEC])
    t = conv.step(user_text="go")
    req = stub.requests[0]
    assert req["thinking"] == {"type":"adaptive"} and req["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in req["betas"]
    assert t.stop == "tool_use" and t.tool_calls[0].arguments == {"query":"select 1"}

def test_anthropic_history_keeps_assistant_content_verbatim(...)
def test_anthropic_tool_results_in_single_user_message(...)
def test_openai_native_tool_call_roundtrip(...)
def test_openai_json_mode_parses_fenced_block(...)
def test_router_falls_back_on_first_step_error():
    r = Router(yaml_path, factories={"a": lambda cfg: Failing(), "b": lambda cfg: FakeModel([Turn("ok",[], "end",{})])})
    assert r.for_role("lead").start("s", []).step(user_text="x").text == "ok"
def test_router_no_fallback_after_bound(...)  # 2nd-step ModelError propagates
def test_router_skips_entries_with_missing_env(...)
```

  (`AnthropicModel`/`OpenAICompatModel` accept an optional `client=` for injection.)
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: provider-neutral llm layer with fallback router`.

---

### Task 9: Agent tools

**Files:**
- Create: `src/dfir/agents/__init__.py`, `src/dfir/agents/tools.py`
- Test: `tests/agents/test_tools.py`

**Interfaces:**
- Consumes: the store connection (Task 4), `Settings`, `ToolSpec`, `ToolResult`
- Produces: `ToolBox(con, settings: Settings, agent_name: str)`:
  - `specs() -> list[ToolSpec]` with JSON schemas for the five tools below
  - `call(call: ToolCall) -> ToolResult`. Unknown tool or bad args → `is_error=True` with a message, never an exception. Output is truncated to `settings.tool_output_chars`, with the suffix `"\n[truncated: N more chars]"`.
  - `sql(query: str)`: only a single statement starting with `SELECT` or `WITH` (case-insensitive, leading comments stripped) is allowed. It runs inside `BEGIN … ROLLBACK`, gets `LIMIT settings.sql_row_cap` if no `LIMIT` is present, and returns a pipe table plus `"(N rows)"`.
  - `search(text: str, artifact: str | None = None, limit: int = 50)`: case-insensitive `ILIKE` over `message` and `object_path`. Returns `id, ts_utc, artifact, host, user, message`.
  - `timeline(around: str, minutes: int = 30, host: str | None = None, limit: int = 100)`
  - `detections(min_severity: str = "medium", limit: int = 100)`: grouped by `rule_name, severity`, with count, first/last ts and up to 5 sample event IDs, ordered by severity then count.
  - `record_finding(title: str, severity: str, confidence: str, narrative: str, event_ids: list[int], mitre: list[str] = [])` inserts with `status='draft'`, `agent=agent_name`, `round=1`, and returns `"recorded finding F<id>"`. Empty `event_ids` → `is_error=True`, `"findings must cite at least one event id"`.

- [ ] **Step 1: Write failing tests** on a store seeded with ~10 events and 2 detections:

```python
@pytest.mark.parametrize("q", ["DROP TABLE events", "select 1; delete from events", "insert into events default values"])
def test_sql_rejects_non_select(toolbox, q): assert toolbox.call(tc("sql", query=q)).is_error
def test_sql_applies_row_cap(toolbox): assert "(200 rows)" in big_store_toolbox.call(tc("sql", query="select * from events")).content
def test_output_truncated(toolbox_small_cap): assert "[truncated:" in ...
def test_record_finding_requires_citation(toolbox): assert toolbox.call(tc("record_finding", ..., event_ids=[])).is_error
def test_record_finding_inserts_draft(toolbox, con): ...
def test_detections_grouped_and_ordered(toolbox): ...
def test_unknown_tool_is_error_not_exception(toolbox): ...
```

- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: read-only agent toolbox`.

---

### Task 10: Agent loop

**Files:**
- Create: `src/dfir/agents/loop.py`
- Test: `tests/agents/test_loop.py`

**Interfaces:**
- Consumes: `ChatModel`, `Conversation`, `Turn`, `ToolResult`, `ModelError`, `ToolBox`
- Produces: `run_agent(model: ChatModel, system: str, task: str, toolbox: ToolBox, max_steps: int, transcript: Path) -> AgentResult`, where `AgentResult(status: str ("done"|"max_steps"|"model_error"|"refusal"), final_text: str, steps: int, error: str = "")`.
  - Loop: `conv.step(user_text=task)`, then while `turn.stop == "tool_use"`, run every tool call (in order) and send all results in one `step(tool_results=…)`. `stop == "end"` → `done` with `final_text = turn.text`. `refusal` → `refusal`. `max_tokens` → send the user text `"Continue."` once, and if it happens again → `done` with partial text. When `max_steps` is reached, send one final user message: `"Step budget reached. Record any remaining findings now, then give your final summary."` with tools still available, allowing up to 3 more steps, then `max_steps`. `ModelError` at any point → `model_error`, `final_text = ""`.
  - The transcript is JSONL, appended per step: `{step, direction: "assistant"|"tool", text, tool_calls, tool_results, usage}`.

- [ ] **Step 1: Write failing tests** with `FakeModel` + a real `ToolBox` on a seeded store:

```python
def test_tool_then_end(): # script: tool_use(sql) -> end("summary")
    r = run_agent(FakeModel([...]), "s", "t", tb, 10, tmp/"t.jsonl")
    assert r.status == "done" and r.final_text == "summary" and r.steps == 2
    assert fake.calls[1]["tool_results"][0].call_id == "c1"
def test_model_error_keeps_recorded_findings(): # tool_use(record_finding) -> raise ModelError
    assert r.status == "model_error" and con.sql("select count(*) from findings").fetchone()[0] == 1
def test_max_steps_gets_wrapup_turn(): ...
def test_transcript_written(): ...
```

- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: agent loop`.

---

### Task 11: Lead agent (M1: single investigator)

**Files:**
- Create: `src/dfir/agents/lead.py`, `prompts/lead.md`
- Test: `tests/agents/test_lead.py`

**Interfaces:**
- Consumes: `run_agent`, `ToolBox`, `Router`, `Case`, `Manifest`, store
- Produces:
  - `build_case_context(case: Case, manifest: Manifest, step_records: list[StepRecord], con) -> str` returns markdown sections in this order: `## Case brief` (the brief, or `"(no brief provided — determine what happened from the evidence)"`), `## Evidence` (ID, kind, size, sha256, status), `## Processing status` (step records, with failed/partial ones and their notes), `## Data overview` (event counts per artifact, min/max `ts_utc`, hosts, users top 10), `## Top detections` (the `detections` tool output with `min_severity="low"`, `limit=30`).
  - `run_lead(case, manifest, step_records, con, router: Router, settings: Settings) -> AgentResult` loads `prompts/lead.md` as the system prompt, appends the DB schema (`DESCRIBE` of the tables), uses `router.for_role("lead")`, writes its transcript to `agents/lead.jsonl`, and uses `max_steps=settings.agent_max_steps`.
  - `prompts/lead.md` must state: the agent's role as a senior DFIR analyst doing deep forensics, that it works only through its tools, that it starts from the brief's hypotheses (or determines the incident type when the brief is empty), that it checks the analyst checklist (initial access, execution, persistence, privilege escalation, credential access, lateral movement, exfiltration, anti-forensics), that every claim must be recorded with `record_finding` citing event IDs taken from tool output, that it must never invent IDs, hosts, users or IOCs, and that its final message is an executive summary (what happened, when, how, impact, open questions). The rest of the wording is left to the builder.

- [ ] **Step 1: Write failing tests**

```python
def test_context_sections_in_order(seeded): ctx = build_case_context(...)
    heads = [l for l in ctx.splitlines() if l.startswith("## ")]
    assert heads == ["## Case brief","## Evidence","## Processing status","## Data overview","## Top detections"]
def test_context_without_brief_says_so(...)
def test_context_lists_failed_steps_with_notes(...)
def test_run_lead_uses_lead_role_and_writes_transcript(...)  # Router with FakeModel factory
```

- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: lead agent for single-investigator flow`.

---

### Task 12: Deterministic verifier and report

**Files:**
- Create: `src/dfir/verify/deterministic.py`, `src/dfir/report/markdown.py`
- Test: `tests/test_verify_report.py`

**Interfaces:**
- Consumes: store, `Case`, `Manifest`, `StepRecord`, `AgentResult`
- Produces:
  - `verify_findings(con) -> VerifySummary(verified: int, rejected: int)`. For each `draft` finding: `rejected` if `event_ids` is empty or any ID is missing from `events`, otherwise `verified`. The reason is written into `findings.verify_note`.
  - `write_report(case, manifest, step_records, lead: AgentResult, con) -> list[Path]` writes `report/report.md`, `report/findings.json` (verified only, each with its cited events inline) and `report/timeline.csv` (all events cited by verified findings, sorted by `ts_utc`: `ts_utc, host, artifact, event_type, user, message, raw_ref, finding_ids`).
  - `report.md` sections in order: `# DFIR Report — <case-id>`; `## Executive summary` (`lead.final_text`, or a notice if empty); `## Evidence` (ID, path name, kind, sha256, md5, status); `## Findings` (verified, by severity then earliest ts; each with title, severity, confidence, MITRE, narrative, and a citation table of `event id | ts_utc | artifact | message | raw_ref`); `## Detection summary` (top 20 rules); `## Limitations` (failed/partial/skipped steps with notes, unsupported/encrypted evidence, rejected-finding count, and the lead status when not `done`, e.g. `model_error: <error>`).

- [ ] **Step 1: Write failing tests**

```python
def test_verifier_rejects_missing_ids(seeded):  # finding with [1, 999999]
    s = verify_findings(con); assert s.rejected == 1
def test_report_excludes_rejected_and_lists_limitations(seeded, tmp_case):
    write_report(case, manifest, [StepRecord("E001","hayabusa","failed",["no EVTX to scan"])],
                 AgentResult("model_error","",3,"429"), con)
    md = (case.report_dir/"report.md").read_text()
    assert "no EVTX to scan" in md and "model_error" in md
    assert "Rejected finding title" not in md
    assert json.loads((case.report_dir/"findings.json").read_text())[0]["events"]
```

- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: deterministic verifier and markdown report`.

---

### Task 13: CLI wiring and end-to-end run

**Files:**
- Create: `src/dfir/cli.py`
- Test: `tests/test_cli_e2e.py`

**Interfaces:**
- Consumes: everything above
- Produces: Typer app `app` with:
  - `dfir run --case NAME [--brief FILE] [--cases-dir DIR=./cases] [--config DIR=./config] EVIDENCE...`. Flow: `Case.open` → copy the brief → custody `case_opened` → `build_manifest(existing=…)` → save the manifest → custody `intake` → `run_pipeline` → `run_lead` (skipped with the note `"no data loaded"` if `events` is empty) → `verify_findings` → `write_report`. Progress goes to stderr as one line per stage/step. It prints the report path. Exit code 0 when a report was written, 2 when no evidence path exists. It never prompts.
  - `dfir doctor [--config DIR]` prints the `check_tools` table and exits 1 if any check fails.

- [ ] **Step 1: Write failing tests**

```python
def test_e2e_with_fake_parsers_and_model(tmp_path, monkeypatch):
    # evidence: a synthetic file identified as raw_disk; playbook overridden to [ok_parser]
    # router factories -> FakeModel: tool_use(record_finding cites event 1) -> end("Exec summary")
    res = CliRunner().invoke(app, ["run","--case","t 1","--brief",str(brief), str(ev)], env=...)
    assert res.exit_code == 0
    md = (tmp_path/"cases/t 1/report/report.md").read_text()
    assert "Exec summary" in md and "## Findings" in md
def test_model_error_still_writes_report(...):  # all providers fail -> exit 0, Limitations shows model_error
def test_missing_evidence_exit_2(...)
```

  Plus `@pytest.mark.slow test_real_e2e`, which runs the real pipeline and the real model when `DFIR_TEST_E01` and `ANTHROPIC_API_KEY` are set, and asserts the report exists with ≥1 verified finding.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run the full suite `pytest -v` → all PASS (slow tests skipped).
- [ ] **Step 5:** Manual check on the analysis machine. Run `.\install.ps1`, then `dfir doctor` (all OK), then `dfir run --case demo --brief brief.md <public Windows E01>`. Expected: `cases/demo/report/report.md` exists, and the Findings section has ≥1 verified finding with citations.
- [ ] **Step 6:** Commit `feat: dfir run end-to-end`.

---

### Task 14: Dependency registry with auto-install (runs right after Task 1)

Added at the user's request: the system must check **all** dependencies and install anything missing by itself.

**Files:**
- Create: `src/dfir/deps.py`, `tests/test_deps.py`
- Modify: `src/dfir/doctor.py` (checks come from the registry; `--fix`; exit code), `install.ps1` (only bootstraps the venv and `pip install -e .[dev]`, then runs `python -m dfir.doctor --fix`; the tool-download logic moves into Python)

**Interfaces:**
- Consumes: `Settings`, `ToolCheck`, `check_tools` (Task 0)
- Produces:
  - `Dependency(name: str, check: Callable[[Settings], ToolCheck], install: Callable[[Settings], None] | None = None, required: bool = True)`
  - `REGISTRY: list[Dependency]`; `register_dependency(dep: Dependency) -> None`. Later milestones add entries (Java, Ghidra, .NET, Zimmerman tools, Volatility) without touching the doctor.
  - `check_tools(settings) -> list[ToolCheck]` keeps its signature and iterates `REGISTRY`.
  - `fix_missing(settings, deps: list[Dependency] | None = None) -> list[ToolCheck]`: for each failing check that has an `install`, runs it, then re-checks. It never raises. An installer exception gives `ToolCheck(name, False, "install failed: <msg>")`. It records nothing in custody (no case is open at this point).
  - Built-in entries:
    - `python` (no installer)
    - one entry per runtime Python package in `pyproject.toml` (`dissect`, `duckdb`, `pyyaml`, `typer`, `anthropic`, `openai`). The installer runs `sys.executable -m pip install <name>`.
    - `hayabusa`: the installer downloads the latest release asset for the current OS/arch (`win-x64` zip on Windows, `lin-x64-gnu` on Linux) from the GitHub releases API into `tools/hayabusa/`, renames the exe to `hayabusa.exe` (Windows) or `hayabusa` (Linux), and marks it executable on Linux.
    - `hayabusa_rules`: the installer runs `hayabusa update-rules` non-interactively.
  - Download helper `download_release_asset(repo: str, asset_pattern: str, dest: Path, opener=urllib.request.urlopen) -> Path`, with an injectable `opener` for tests.
  - `python -m dfir.doctor [--fix] [--config DIR]` prints the table and exits 1 if any **required** check still fails, otherwise 0. A missing settings file gives a clear error and exit 1.
- Task 13 addition: `dfir run` calls `fix_missing` before intake. Required deps that are still missing are listed in the report's Limitations, and the run continues with what works.

- [ ] **Step 1: Write failing tests**

```python
def test_fix_missing_installs_and_rechecks(settings):
    state = {"ok": False}
    dep = Dependency("thing", check=lambda s: ToolCheck("thing", state["ok"], "x"),
                     install=lambda s: state.update(ok=True))
    assert fix_missing(settings, [dep])[0].ok is True

def test_fix_missing_installer_error_reported(settings):
    def boom(s): raise RuntimeError("no network")
    dep = Dependency("t", check=lambda s: ToolCheck("t", False, ""), install=boom)
    r = fix_missing(settings, [dep])[0]
    assert r.ok is False and "install failed: no network" in r.detail

def test_download_release_asset_renames_exe(tmp_path):
    # opener stub serves releases JSON, then a zip with 'hayabusa-4.5.1-win-x64.exe'
    p = install_hayabusa_into(tmp_path/"tools"/"hayabusa", opener=stub, os_name="windows")
    assert p.name == "hayabusa.exe" and p.exists()

def test_doctor_exit_code(monkeypatch): # required failing -> 1; optional failing only -> 0
def test_registry_covers_pyproject_runtime_deps(): # names parsed from pyproject.toml ⊆ registry names
```

- [ ] **Step 2:** Run `pytest tests/test_deps.py tests/test_doctor.py -v` → FAIL.
- [ ] **Step 3:** Implement. Also fix the Task 0 deferred minors that are in scope here: doctor `__main__` exits non-zero on failure, and a missing settings file gives a clear error.
- [ ] **Step 4:** Run the full suite → PASS. Then run `python -m dfir.doctor --fix` for real on this machine and include its output in the report.
- [ ] **Step 5:** Commit `feat: dependency registry with auto-install`.

---

## Self-review notes

- Spec coverage (M1 scope): intake (§5.2: identification, hashing, manifest, custody, encrypted flag) → Tasks 1–3, 5. Parsing (§5.3: playbooks, plugin contract, failure isolation, Dissect + Hayabusa, resume) → Tasks 5–7. Store (§5.4) → Task 4. Agents (§5.5: tools, loop, lead) → Tasks 9–11. Verifier and report (§5.5, §5.7: md, findings.json, timeline.csv) → Task 12. Model routing (§5.6: Anthropic + OpenAI-compatible, JSON fallback, provider fallback) → Task 8. Runtime (§5.1: install.ps1, doctor) → Task 0.
- Deferred to later milestone plans: specialists, rounds, hypotheses/leads usage, the correlation agent, the LLM verifier, report.html, iocs.csv, mitre.json, `dfir status`, encryption keys (`--key`), Linux/memory/logs/AWS parsers, the deep tier, and mid-case evidence additions beyond rerun-resume.
